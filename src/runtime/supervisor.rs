//! Starts one tunnel on Linux, runs it, and undoes every system change.

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::future::{Future, pending};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::event_loop::{drive_with_queries, serve_with_queries};
use super::key_files::{load_private_identity, load_public_identity};
use super::notify::{NOTIFY_SOCKET, Notifier, watchdog_interval};
use super::queries::{self, QueryHandle};
use super::status::{
    PeerReport, ServerReport, StatusReport, StatusSocket, TrafficReport, state_label,
};
use crate::config::{ClientConfig, Config, InterfaceConfig, RoleConfig};
use crate::crypto::identity::{IdentityId, PrivateIdentity, PublicIdentity};
use crate::net::cidr::IpCidr;
use crate::net::full_tunnel::FullTunnelPlan;
use crate::platform::linux::dns::InstalledDnsConfiguration;
use crate::platform::linux::firewall::{
    InstalledIpv6Block, InstalledKillSwitch, InstalledNat, KillSwitch, Nat,
};
use crate::platform::linux::route_discovery::discover_physical_route;
use crate::platform::linux::routes::InstalledFullTunnelRoutes;
use crate::platform::linux::tun::{TunDevice, add_ipv6_address};
use crate::tunnel::{ClientTunnel, Endpoint, Event, Limits, ServerPeer, ServerTunnel, Timers};

/// The error type of [`run`] and [`load_keys`]: any failure while starting,
/// running, or cleaning up a tunnel.
pub type RunError = Box<dyn Error + Send + Sync>;

/// Reports to the service manager when there is one, and never fails: a
/// manager that has gone away is logged, not a reason to stop the tunnel.
struct Reporter {
    notifier: Option<Notifier>,
    /// How often the manager wants to hear that the process is alive.
    watchdog: Option<Duration>,
}

impl Reporter {
    fn from_environment() -> Self {
        let notifier = match Notifier::from_environment() {
            Ok(notifier) => notifier,
            Err(error) => {
                log::warn!("ignoring {NOTIFY_SOCKET}: {error}");
                None
            }
        };
        let watchdog = watchdog_interval().filter(|_| notifier.is_some());

        if let Some(interval) = watchdog {
            log::info!(
                "the service manager expects a sign of life every {} s",
                interval.as_secs_f64()
            );
        }

        Self { notifier, watchdog }
    }

    /// Reports nothing, whatever the environment says.
    const fn silent() -> Self {
        Self {
            notifier: None,
            watchdog: None,
        }
    }

    fn send(&self, what: &str, send: impl FnOnce(&Notifier) -> std::io::Result<()>) {
        if let Some(notifier) = &self.notifier
            && let Err(error) = send(notifier)
        {
            log::debug!("could not report {what} to the service manager: {error}");
        }
    }

    /// Pets the watchdog at half its interval for as long as it is polled,
    /// which is as long as the event loop beside it runs. It is this task
    /// that proves the process alive: if the loop stalls, so does this.
    async fn keep_alive(&self) {
        let Some(interval) = self.watchdog else {
            return pending().await;
        };
        let mut ticks = tokio::time::interval(interval / 2);

        // The first tick is immediate; the loop has not proven anything yet.
        ticks.tick().await;

        loop {
            ticks.tick().await;
            self.send("liveness", Notifier::watchdog);
        }
    }

    fn ready(&self) {
        self.send("readiness", Notifier::ready);
    }

    fn reloading(&self) {
        self.send("reloading", Notifier::reloading);
    }

    fn stopping(&self) {
        self.send("stopping", Notifier::stopping);
    }

    fn status(&self, text: &str) {
        self.send("status", |notifier| notifier.status(text));
    }
}

/// What every status report of this process says, whatever the tunnel is
/// doing at the moment.
#[derive(Clone)]
struct ReportBase {
    role: &'static str,
    interface: String,
    identity: String,
    listen: SocketAddr,
    started: Instant,
}

impl ReportBase {
    fn report(&self, peers: Vec<PeerReport>, server: Option<ServerReport>) -> StatusReport {
        StatusReport {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            role: self.role.to_owned(),
            interface: self.interface.clone(),
            identity: self.identity.clone(),
            listen: self.listen,
            uptime_seconds: self.started.elapsed().as_secs(),
            peers,
            server,
        }
    }
}

/// What the client and the server event loops share: the service manager,
/// the status socket, and the facts every report repeats.
struct Service {
    reporter: Reporter,
    status: Option<StatusSocket>,
    base: ReportBase,
}

impl Service {
    /// Answers status requests for as long as it is polled, with `report`
    /// asked for each one; waits forever when there is no status socket.
    async fn serve_status(&self, report: impl AsyncFnMut() -> Option<StatusReport>) {
        match &self.status {
            Some(status) => status.serve(report).await,
            None => pending().await,
        }
    }
}

/// A peer's identity together with what the configuration says about it.
pub struct LoadedPeer {
    /// The peer's name in the configuration; `"server"` for a client's peer.
    pub name: String,
    /// The peer's pinned public identity.
    pub identity: PublicIdentity,
    /// Inner networks that belong to the peer.
    pub allowed_ips: Vec<IpCidr>,
}

/// Every key a configuration refers to, loaded and checked.
pub struct LoadedKeys {
    /// This host's private identity.
    pub identity: PrivateIdentity,
    /// The configured peers, in configuration order.
    pub peers: Vec<LoadedPeer>,
}

/// Validates `config` and loads every key file it names.
///
/// Besides what each file must satisfy on its own, a peer may not have this
/// host's identity, and two peers may not share one. Needs no privileges, so
/// it is also what `quantunnel check` runs.
pub fn load_keys(config: &Config) -> Result<LoadedKeys, RunError> {
    config.validate()?;

    let identity = load_private_identity(&config.interface.private_key)?;
    let mut peers = Vec::new();

    match &config.role {
        RoleConfig::Client(client) => peers.push(LoadedPeer {
            name: "server".to_owned(),
            identity: load_public_identity(&client.server.public_key)?,
            allowed_ips: client.server.allowed_ips.clone(),
        }),
        RoleConfig::Server(server) => {
            for peer in &server.peers {
                peers.push(LoadedPeer {
                    name: peer.name.clone(),
                    identity: load_public_identity(&peer.public_key)?,
                    allowed_ips: peer.allowed_ips.clone(),
                });
            }
        }
    }

    for (index, peer) in peers.iter().enumerate() {
        if peer.identity.id() == identity.public().id() {
            return Err(format!(
                "peer {:?} has this host's own identity; each side needs its own key pair",
                peer.name
            )
            .into());
        }

        if let Some(earlier) = peers[..index]
            .iter()
            .find(|earlier| earlier.identity.id() == peer.identity.id())
        {
            return Err(format!(
                "peers {:?} and {:?} have the same identity",
                earlier.name, peer.name
            )
            .into());
        }
    }

    Ok(LoadedKeys { identity, peers })
}

fn create_device(interface: &InterfaceConfig) -> Result<TunDevice, RunError> {
    let name = interface.name.as_str();

    let device = TunDevice::create(
        name,
        interface.address.address(),
        interface.address.netmask(),
        interface.mtu,
    )
    .map_err(|error| format!("could not create {name}: {error} (CAP_NET_ADMIN is required)"))?;

    if let Some(address6) = interface.address6 {
        add_ipv6_address(name, address6)
            .map_err(|error| format!("could not give {name} the address {address6}: {error}"))?;
    }

    Ok(device)
}

/// Runs one tunnel until `shutdown` completes or an unrecoverable I/O error
/// occurs.
///
/// Every system change is made before the first handshake and stays in place
/// while the tunnel reconnects: the TUN interface, and for a client the
/// full-tunnel routes, the DNS policy, and the IPv6 block or the kill
/// switch. Traffic is therefore dropped instead of leaving by the physical
/// interface. The changes are undone before this function returns, whether
/// it returns normally or with an error, with one exception: the kill switch
/// is removed only when `shutdown` completes. If the tunnel stops because of
/// an error the kill switch stays, so the host does not fall back to the
/// open network; the next start replaces it, and
/// [`remove_kill_switch`](crate::platform::linux::firewall::remove_kill_switch)
/// clears it.
///
/// When the process was started by a service manager with a notification
/// socket (`systemd`'s `Type=notify`), the tunnel reports that it is ready
/// once it can carry traffic: a client after its first handshake, a server
/// as soon as it listens. It also reports a status line and that it is
/// stopping. Without such a socket nothing is reported.
///
/// Must be called from inside a `tokio` runtime, and needs `CAP_NET_ADMIN`.
pub async fn run(config: &Config, shutdown: impl Future<Output = ()>) -> Result<(), RunError> {
    // A channel nobody can send on: this tunnel is never reloaded.
    let (_, reloads) = mpsc::channel(1);

    run_with_reloads(config, shutdown, reloads).await
}

/// [`run`], and in addition a server applies every configuration that
/// arrives on `reloads` to its peers without stopping.
///
/// Peers that are new in the configuration are added, peers that are gone
/// are removed and their sessions end at once, and a peer whose
/// `allowed_ips` changed is replaced, so it reconnects under the new rules.
/// Peers that did not change keep their sessions. A configuration that is
/// not valid, or whose keys cannot be loaded, is logged and changes nothing.
///
/// Only the peers are applied. A change to the interface section, including
/// the private key, is reported in the log and takes effect at the next
/// start. A client has nothing that can change while it runs and logs that.
///
/// `shutdown::reload_requested` produces such a channel from `SIGHUP` and
/// a configuration file; a program with its own source of truth sends
/// `Config` values built in code.
pub async fn run_with_reloads(
    config: &Config,
    shutdown: impl Future<Output = ()>,
    reloads: mpsc::Receiver<Config>,
) -> Result<(), RunError> {
    start(config, shutdown, reloads, Reporter::from_environment()).await
}

/// [`run`] for a tunnel that is one part of a longer-lived service: it
/// reports nothing to a service manager.
///
/// [`run`] tells `systemd` that the process is ready when the tunnel is, and
/// that it is stopping when the tunnel stops. A program that starts and
/// stops tunnels while it keeps running, as `daemon` does, must
/// make those reports itself, about itself.
pub async fn run_embedded(
    config: &Config,
    shutdown: impl Future<Output = ()>,
) -> Result<(), RunError> {
    let (_, reloads) = mpsc::channel(1);

    start(config, shutdown, reloads, Reporter::silent()).await
}

async fn start(
    config: &Config,
    shutdown: impl Future<Output = ()>,
    reloads: mpsc::Receiver<Config>,
    reporter: Reporter,
) -> Result<(), RunError> {
    let LoadedKeys { identity, peers } = load_keys(config)?;
    let identity = Arc::new(identity);
    let listen = config.interface.listen;

    log::info!(
        "{} identity {}",
        config.role.label(),
        identity.public().id()
    );

    for peer in &peers {
        log::info!("peer {:?} identity {}", peer.name, peer.identity.id());
    }

    let socket = UdpSocket::bind(listen)
        .await
        .map_err(|error| format!("could not bind UDP {listen}: {error}"))?;
    let status = match &config.interface.status_socket {
        Some(path) => Some(StatusSocket::bind(path).map_err(|error| {
            format!(
                "could not bind the status socket {}: {error}",
                path.display()
            )
        })?),
        None => None,
    };

    if let Some(status) = &status {
        log::info!("answering status requests on {}", status.path().display());
    }

    let service = Service {
        reporter,
        status,
        base: ReportBase {
            role: config.role.label(),
            interface: config.interface.name.clone(),
            identity: identity.public().id().to_string(),
            listen: socket.local_addr()?,
            started: Instant::now(),
        },
    };

    match &config.role {
        RoleConfig::Client(client) => {
            let server = peers
                .into_iter()
                .next()
                .ok_or("the configuration has no server")?;

            run_client(
                &config.interface,
                client,
                identity,
                server,
                socket,
                Control { shutdown, reloads },
                &service,
            )
            .await
        }
        RoleConfig::Server(server) => {
            run_server(
                &config.interface,
                server.nat,
                identity,
                peers,
                socket,
                Control { shutdown, reloads },
                &service,
            )
            .await
        }
    }
}

async fn run_client(
    interface: &InterfaceConfig,
    client: &ClientConfig,
    identity: Arc<PrivateIdentity>,
    server: LoadedPeer,
    socket: UdpSocket,
    control: Control<impl Future<Output = ()>>,
    service: &Service,
) -> Result<(), RunError> {
    let Control {
        shutdown,
        mut reloads,
    } = control;
    let reporter = &service.reporter;
    let name = interface.name.as_str();
    // Before anything is changed: a name that cannot be found is a tunnel
    // that cannot start, and must leave nothing behind.
    let endpoint =
        super::resolve::resolve(&client.server.endpoint, socket.local_addr()?.is_ipv4()).await?;
    let server_identity = server.identity.id().to_string();

    // Connecting restricts the socket to one network address. Who is at that
    // address is decided by the handshake, not by this.
    socket.connect(endpoint).await?;

    // The route to the server must be looked up before any route sends
    // ordinary traffic into the tunnel.
    let physical_route = if client.full_tunnel {
        let IpAddr::V4(server_ip) = endpoint.ip() else {
            return Err("full_tunnel requires an IPv4 peer endpoint".into());
        };

        Some(discover_physical_route(server_ip)?)
    } else {
        None
    };

    let mut device = create_device(interface)?;

    log::info!(
        "created {name} with address {}; UDP {} to {endpoint}",
        interface.address,
        socket.local_addr()?,
    );

    let mut routes = match physical_route.as_ref() {
        Some(physical_route) => {
            let ipv6 = client.full_tunnel_ipv6(interface);
            let mut plan = FullTunnelPlan::new(endpoint.ip())?;

            if ipv6 {
                plan = plan.with_ipv6();
            }

            let routes = InstalledFullTunnelRoutes::install(&plan, physical_route, name)?;

            log::info!(
                "installed {} full-tunnel routes through {name}",
                if ipv6 { "IPv4 and IPv6" } else { "IPv4" }
            );

            Some(routes)
        }
        None => None,
    };

    // Declared after the routes so that an early return reverts the resolver
    // policy before the routes that carry DNS through the tunnel disappear.
    let mut dns = if client.dns.is_empty() {
        None
    } else {
        let dns = InstalledDnsConfiguration::install(name, &client.dns)?;

        log::info!("routing DNS through {:?} on {name}", client.dns);

        Some(dns)
    };

    // The firewall comes last, when everything it would otherwise block
    // from being set up is in place. The kill switch covers IPv6 itself.
    let mut ipv6_block = if client.block_ipv6 && !client.kill_switch {
        // A tunnel with an IPv6 address carries IPv6: to its own network,
        // or to everywhere when the full tunnel takes IPv6 too. Either way
        // none may leave by another interface.
        let block = InstalledIpv6Block::install(interface.address6.map(|_| name))?;

        log::info!("blocking IPv6 outside the tunnel");

        Some(block)
    } else {
        None
    };

    let mut kill_switch = if client.kill_switch {
        let rules = KillSwitch::new(name, endpoint, client.allow_lan)?;
        let kill_switch = InstalledKillSwitch::install(&rules)?;

        log::info!(
            "kill switch on: only {name} and UDP to {endpoint} may leave this host{}",
            if client.allow_lan {
                ", plus private networks"
            } else {
                ""
            }
        );

        if client.dns.is_empty() {
            log::warn!(
                "kill switch without client.dns: a resolver on the local network will not \
                 be reachable"
            );
        }

        Some(kill_switch)
    } else {
        None
    };

    let mut tunnel = ClientTunnel::new(
        identity,
        Arc::new(server.identity),
        server.allowed_ips,
        Timers::default(),
        Instant::now(),
    );
    // Ready means able to carry traffic, which for a client is the first
    // completed handshake. Before that the service is still starting.
    let mut ready = false;
    let (ask, queries) = queries::channel(8);

    reporter.status(&format!("connecting to {endpoint}"));

    let tunnel = drive_with_queries(
        &mut tunnel,
        &socket,
        &mut device,
        shutdown,
        |event| match event {
            Event::Established { .. } => {
                if !ready {
                    ready = true;
                    reporter.ready();
                }

                reporter.status(&format!("connected to {endpoint}"));
            }
            Event::PeerUnreachable | Event::SessionExpired => {
                reporter.status(&format!("reconnecting to {endpoint}"));
            }
            Event::HandshakeTimedOut => {
                reporter.status(&format!("no answer from {endpoint} yet; retrying"));
            }
            Event::Rekeyed | Event::Roamed { .. } => {}
        },
        queries,
    );
    let outcome = tokio::select! {
        outcome = tunnel => outcome,
        () = reporter.keep_alive() => unreachable!("the watchdog loop never ends"),
        () = service.serve_status(async || {
            let base = service.base.clone();
            let server_identity = server_identity.clone();

            ask.ask(move |client: &ClientTunnel| {
                base.report(
                    vec![PeerReport {
                        name: "server".to_owned(),
                        identity: server_identity,
                        state: state_label(client.state()).to_owned(),
                        endpoint: Some(endpoint),
                        traffic: TrafficReport::new(&client.traffic(), Instant::now()),
                    }],
                    None,
                )
            })
            .await
        }) => unreachable!("the status socket never closes on its own"),
        () = async {
            while reloads.recv().await.is_some() {
                log::warn!(
                    "reload ignored: a client's configuration takes effect when it is restarted"
                );
            }

            pending().await
        } => unreachable!("waiting for reloads never ends"),
    };

    reporter.stopping();
    log::info!("stopping");

    // A requested stop opens the host again. A failure does not: that is
    // the case a kill switch exists for.
    if let Some(kill_switch) = kill_switch.as_mut() {
        if outcome.is_ok() {
            kill_switch.remove()?;
            log::info!("kill switch off");
        } else {
            log::warn!(
                "the tunnel failed, so the kill switch stays on; \
                 run `quantunnel kill-switch off` to remove it"
            );
        }
    }

    if let Some(ipv6_block) = ipv6_block.as_mut() {
        ipv6_block.remove()?;
        log::info!("IPv6 block removed");
    }

    if let Some(dns) = dns.as_mut() {
        dns.remove()?;
        log::info!("restored DNS configuration");
    }

    if let Some(routes) = routes.as_mut() {
        routes.remove()?;
        log::info!("removed IPv4 full-tunnel routes");
    }

    outcome.map_err(Into::into)
}

async fn run_server(
    interface: &InterfaceConfig,
    nat: bool,
    identity: Arc<PrivateIdentity>,
    peers: Vec<LoadedPeer>,
    socket: UdpSocket,
    control: Control<impl Future<Output = ()>>,
    service: &Service,
) -> Result<(), RunError> {
    let Control {
        shutdown,
        mut reloads,
    } = control;
    let reporter = &service.reporter;
    let server_id = identity.public().id();
    let mut tunnel = ServerTunnel::new(
        identity,
        Timers::default(),
        Limits::default(),
        Instant::now(),
    )?;
    let mut roster = Roster::default();

    for peer in peers {
        roster.peers.insert(
            peer.identity.id(),
            Enrolled {
                name: peer.name.clone(),
                allowed_ips: peer.allowed_ips.clone(),
            },
        );
        tunnel
            .add_peer(ServerPeer {
                identity: peer.identity,
                allowed_ips: peer.allowed_ips,
            })
            .map_err(|error| format!("peer {:?}: {error}", peer.name))?;
    }

    let mut device = create_device(interface)?;

    log::info!(
        "created {} with address {}; serving {} peers on UDP {}",
        interface.name,
        interface.address,
        roster.peers.len(),
        socket.local_addr()?,
    );

    // After the interface exists, so that a server that cannot have one
    // changes nothing else. Removed when this function returns, however it
    // returns.
    let mut nat = if nat {
        let mut rules = Nat::new(&interface.name, interface.address.network())?;
        let mut networks = interface.address.network().to_string();

        if let Some(address6) = interface.address6 {
            rules = rules.with_ipv6(address6.network());
            networks = format!("{networks} and {}", address6.network());
        }

        let installed = InstalledNat::install(&rules)?;

        log::info!(
            "passing traffic from {networks} on to other networks under this host's address{}",
            match (
                installed.enabled_forwarding(),
                installed.enabled_ipv6_forwarding()
            ) {
                (true, true) => "; IPv4 and IPv6 forwarding turned on",
                (true, false) => "; IPv4 forwarding turned on",
                (false, true) => "; IPv6 forwarding turned on",
                (false, false) => "",
            }
        );

        Some(installed)
    } else {
        None
    };

    // Shared by the event callback, the status report, and reloads, all of
    // which run on this one task; the lock is never held across a wait.
    let roster = Mutex::new(roster);
    let (ask, queries) = queries::channel(8);

    // A server never initiates, so it is ready as soon as it listens.
    reporter.ready();
    reporter.status(&lock(&roster).summary());

    let tunnel = serve_with_queries(
        &mut tunnel,
        &socket,
        &mut device,
        shutdown,
        |peer, event| {
            let mut roster = lock(&roster);
            let name = roster
                .peers
                .get(&peer)
                .map_or_else(|| "?".to_owned(), |enrolled| enrolled.name.clone());
            let changed = match event {
                Event::Established { .. } => {
                    log::info!("peer {name:?}: session established");
                    roster.connected.insert(peer)
                }
                Event::PeerUnreachable | Event::SessionExpired => {
                    log::info!("peer {name:?}: {event}");
                    roster.connected.remove(&peer)
                }
                event => {
                    log::info!("peer {name:?}: {event}");
                    false
                }
            };

            if changed {
                reporter.status(&roster.summary());
            }
        },
        queries,
    );
    let outcome = tokio::select! {
        outcome = tunnel => outcome,
        () = reporter.keep_alive() => unreachable!("the watchdog loop never ends"),
        () = service.serve_status(async || {
            let names = lock(&roster).names();

            server_report(&ask, service.base.clone(), names).await
        }) => unreachable!("the status socket never closes on its own"),
        () = async {
            while let Some(config) = reloads.recv().await {
                reporter.reloading();

                match reload_peers(&ask, &roster, interface, &server_id, &config).await {
                    Ok(summary) => log::info!("reloaded: {summary}"),
                    Err(error) => log::error!("reload failed; nothing was changed: {error}"),
                }

                reporter.status(&lock(&roster).summary());
                reporter.ready();
            }

            pending().await
        } => unreachable!("waiting for reloads never ends"),
    };

    reporter.stopping();
    log::info!("stopping");

    if let Some(nat) = nat.as_mut() {
        nat.remove()?;
        log::info!("no longer passing traffic on");
    }

    outcome.map_err(Into::into)
}

/// What the caller of [`run_with_reloads`] uses to steer a running tunnel.
struct Control<S> {
    /// Completes when the tunnel should stop.
    shutdown: S,
    /// New configurations to apply while running.
    reloads: mpsc::Receiver<Config>,
}

/// What a server remembers about an enrolled peer between reloads.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Enrolled {
    name: String,
    allowed_ips: Vec<IpCidr>,
}

/// The peers a running server has, and which of them are connected.
#[derive(Default)]
struct Roster {
    peers: HashMap<IdentityId, Enrolled>,
    connected: HashSet<IdentityId>,
}

impl Roster {
    /// The status line shown by the service manager.
    fn summary(&self) -> String {
        format!(
            "{} of {} peers connected",
            self.connected.len(),
            self.peers.len()
        )
    }

    fn names(&self) -> HashMap<IdentityId, String> {
        self.peers
            .iter()
            .map(|(identity, enrolled)| (*identity, enrolled.name.clone()))
            .collect()
    }
}

/// Locks the roster. Nothing panics while holding it, and if something
/// did, the roster would still be the best information available.
fn lock(roster: &Mutex<Roster>) -> std::sync::MutexGuard<'_, Roster> {
    roster.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What has to happen to a server's peers to match a new configuration.
#[derive(Default)]
struct PeerChanges {
    /// Peers that are not in the new configuration.
    removed: Vec<IdentityId>,
    /// Peers the server does not have yet.
    added: Vec<LoadedPeer>,
    /// Peers whose networks changed: removed, then added again.
    replaced: Vec<LoadedPeer>,
    /// Peers that only have a new name.
    renamed: Vec<(IdentityId, String)>,
    /// Peers that stay exactly as they are.
    unchanged: usize,
}

impl PeerChanges {
    fn summary(&self) -> String {
        format!(
            "{} added, {} removed, {} replaced, {} renamed, {} unchanged",
            self.added.len(),
            self.removed.len(),
            self.replaced.len(),
            self.renamed.len(),
            self.unchanged
        )
    }
}

/// Compares the peers a server has with the peers it should have.
fn peer_changes(current: &HashMap<IdentityId, Enrolled>, wanted: Vec<LoadedPeer>) -> PeerChanges {
    let mut changes = PeerChanges::default();
    let wanted_ids: HashSet<IdentityId> = wanted.iter().map(|peer| peer.identity.id()).collect();

    changes.removed = current
        .keys()
        .filter(|identity| !wanted_ids.contains(identity))
        .copied()
        .collect();

    for peer in wanted {
        let Some(enrolled) = current.get(&peer.identity.id()) else {
            changes.added.push(peer);
            continue;
        };
        // The order networks are written in does not matter.
        let same_networks = enrolled.allowed_ips.len() == peer.allowed_ips.len()
            && enrolled
                .allowed_ips
                .iter()
                .all(|network| peer.allowed_ips.contains(network));

        if !same_networks {
            changes.replaced.push(peer);
        } else if enrolled.name != peer.name {
            changes.renamed.push((peer.identity.id(), peer.name));
        } else {
            changes.unchanged += 1;
        }
    }

    changes
}

/// Makes a running server's peers match `config`.
///
/// Everything that can be refused is checked before the first change, so a
/// bad configuration leaves the server as it was.
async fn reload_peers(
    ask: &QueryHandle<ServerTunnel>,
    roster: &Mutex<Roster>,
    running: &InterfaceConfig,
    server_id: &IdentityId,
    config: &Config,
) -> Result<String, RunError> {
    if !matches!(config.role, RoleConfig::Server(_)) {
        return Err("the new configuration is not a server's".into());
    }

    let keys = load_keys(config)?;

    if &config.interface != running || keys.identity.public().id() != *server_id {
        log::warn!(
            "the [interface] section or the private key changed; that takes effect when the \
             server is restarted. Only the peers were reloaded."
        );
    }

    // A peer may not carry the identity this server is actually running
    // with, which is not necessarily the one in the new file.
    if let Some(peer) = keys
        .peers
        .iter()
        .find(|peer| peer.identity.id() == *server_id)
    {
        return Err(format!("peer {:?} has this server's own identity", peer.name).into());
    }

    let changes = peer_changes(&lock(roster).peers, keys.peers);
    let summary = changes.summary();
    let PeerChanges {
        removed,
        added,
        replaced,
        renamed,
        ..
    } = changes;

    // What the roster must record afterwards, before the peers move into
    // the event loop.
    let enrolled: Vec<(IdentityId, Enrolled)> = added
        .iter()
        .chain(&replaced)
        .map(|peer| {
            (
                peer.identity.id(),
                Enrolled {
                    name: peer.name.clone(),
                    allowed_ips: peer.allowed_ips.clone(),
                },
            )
        })
        .collect();
    let dropped: Vec<IdentityId> = removed
        .iter()
        .copied()
        .chain(replaced.iter().map(|peer| peer.identity.id()))
        .collect();

    let refused = {
        let dropped = dropped.clone();

        ask.change(move |server: &mut ServerTunnel| {
            // Removals first, so a network can move from one peer to another.
            for identity in &dropped {
                server.remove_peer(identity);
            }

            let mut refused = Vec::new();

            for peer in added.into_iter().chain(replaced) {
                let identity = peer.identity.id();

                if let Err(error) = server.add_peer(ServerPeer {
                    identity: peer.identity,
                    allowed_ips: peer.allowed_ips,
                }) {
                    refused.push((identity, peer.name, error.to_string()));
                }
            }

            refused
        })
        .await
        .ok_or("the server is stopping")?
    };

    let mut roster = lock(roster);

    for identity in &dropped {
        roster.peers.remove(identity);
        roster.connected.remove(identity);
    }

    for (identity, entry) in enrolled {
        roster.peers.insert(identity, entry);
    }

    for (identity, name) in renamed {
        if let Some(enrolled) = roster.peers.get_mut(&identity) {
            enrolled.name = name;
        }
    }

    // Validation makes this unreachable; if it happens the roster must
    // still say what the server really has.
    for (identity, name, error) in &refused {
        roster.peers.remove(identity);
        log::error!("peer {name:?} could not be added: {error}");
    }

    Ok(summary)
}

/// Asks the server event loop for a report on every peer, in name order.
async fn server_report(
    ask: &QueryHandle<ServerTunnel>,
    base: ReportBase,
    names: HashMap<IdentityId, String>,
) -> Option<StatusReport> {
    ask.ask(move |server: &ServerTunnel| {
        let now = Instant::now();
        let mut peers: Vec<PeerReport> = server
            .peers()
            .map(|peer| PeerReport {
                name: names.get(&peer.identity).cloned().unwrap_or_default(),
                identity: peer.identity.to_string(),
                state: state_label(peer.state).to_owned(),
                endpoint: peer.endpoint,
                traffic: TrafficReport::new(&peer.traffic, now),
            })
            .collect();

        peers.sort_by(|a, b| a.name.cmp(&b.name));

        base.report(
            peers,
            Some(ServerReport {
                pending_handshakes: server.pending_handshakes(),
                under_load: server.is_under_load(),
                datagrams_received: server.datagrams_received(),
            }),
        )
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::{Enrolled, LoadedPeer, PeerChanges, peer_changes};
    use crate::crypto::identity::{IdentityId, PrivateIdentity, PublicIdentity};
    use crate::net::cidr::IpCidr;

    fn identity() -> PublicIdentity {
        PrivateIdentity::generate().unwrap().public().clone()
    }

    fn networks(texts: &[&str]) -> Vec<IpCidr> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    fn loaded(name: &str, identity: &PublicIdentity, allowed_ips: &[&str]) -> LoadedPeer {
        LoadedPeer {
            name: name.to_owned(),
            identity: identity.clone(),
            allowed_ips: networks(allowed_ips),
        }
    }

    fn current(peers: &[(&str, &PublicIdentity, &[&str])]) -> HashMap<IdentityId, Enrolled> {
        peers
            .iter()
            .map(|(name, identity, allowed_ips)| {
                (
                    identity.id(),
                    Enrolled {
                        name: (*name).to_owned(),
                        allowed_ips: networks(allowed_ips),
                    },
                )
            })
            .collect()
    }

    fn names(peers: &[LoadedPeer]) -> Vec<&str> {
        peers.iter().map(|peer| peer.name.as_str()).collect()
    }

    #[test]
    fn an_identical_configuration_changes_nothing() {
        let (laptop, phone) = (identity(), identity());
        let running = current(&[
            ("laptop", &laptop, &["10.210.0.2/32"]),
            ("phone", &phone, &["10.210.0.3/32", "10.210.9.0/24"]),
        ]);
        let PeerChanges {
            removed,
            added,
            replaced,
            renamed,
            unchanged,
        } = peer_changes(
            &running,
            vec![
                // The order of peers and of networks is not a change.
                loaded("phone", &phone, &["10.210.9.0/24", "10.210.0.3/32"]),
                loaded("laptop", &laptop, &["10.210.0.2/32"]),
            ],
        );

        assert!(removed.is_empty() && added.is_empty() && replaced.is_empty());
        assert!(renamed.is_empty());
        assert_eq!(unchanged, 2);
    }

    #[test]
    fn new_and_missing_peers_are_added_and_removed() {
        let (laptop, phone, tablet) = (identity(), identity(), identity());
        let running = current(&[
            ("laptop", &laptop, &["10.210.0.2/32"]),
            ("phone", &phone, &["10.210.0.3/32"]),
        ]);
        let changes = peer_changes(
            &running,
            vec![
                loaded("laptop", &laptop, &["10.210.0.2/32"]),
                loaded("tablet", &tablet, &["10.210.0.4/32"]),
            ],
        );

        assert_eq!(changes.removed, [phone.id()]);
        assert_eq!(names(&changes.added), ["tablet"]);
        assert!(changes.replaced.is_empty() && changes.renamed.is_empty());
        assert_eq!(changes.unchanged, 1);
        assert_eq!(
            changes.summary(),
            "1 added, 1 removed, 0 replaced, 0 renamed, 1 unchanged"
        );
    }

    #[test]
    fn changed_networks_replace_a_peer_and_a_new_name_only_renames_it() {
        let (laptop, phone) = (identity(), identity());
        let running = current(&[
            ("laptop", &laptop, &["10.210.0.2/32"]),
            ("phone", &phone, &["10.210.0.3/32"]),
        ]);
        let changes = peer_changes(
            &running,
            vec![
                loaded("laptop", &laptop, &["10.210.0.2/32", "10.210.5.0/24"]),
                loaded("pixel", &phone, &["10.210.0.3/32"]),
            ],
        );

        assert!(changes.removed.is_empty() && changes.added.is_empty());
        assert_eq!(names(&changes.replaced), ["laptop"]);
        assert_eq!(changes.renamed, [(phone.id(), "pixel".to_owned())]);
        assert_eq!(changes.unchanged, 0);
    }

    #[test]
    fn a_key_swapped_under_the_same_name_is_a_removal_and_an_addition() {
        let (old, new) = (identity(), identity());
        let running = current(&[("laptop", &old, &["10.210.0.2/32"])]);
        let changes = peer_changes(&running, vec![loaded("laptop", &new, &["10.210.0.2/32"])]);

        assert_eq!(changes.removed, [old.id()]);
        assert_eq!(names(&changes.added), ["laptop"]);
    }

    #[test]
    fn an_empty_start_adds_everything() {
        let laptop = identity();
        let changes = peer_changes(
            &HashMap::new(),
            vec![loaded("laptop", &laptop, &["10.210.0.2/32"])],
        );

        assert_eq!(names(&changes.added), ["laptop"]);
        assert!(changes.removed.is_empty());
    }
}
