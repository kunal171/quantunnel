//! Enrolling a device with one file instead of hand-written configuration.
//!
//! Joining a network used to take a key pair on each side, two public keys
//! copied across, an address chosen by hand, and two TOML files. An
//! `Invite` carries all of that:
//!
//! 1. On the server, `create` picks the next free address, generates the
//!    device's identity, adds the device to the server's configuration, and
//!    returns an invite.
//! 2. The invite travels to the device as a small text file.
//! 3. On the device, `accept` turns it into a key file and a configuration
//!    that `quantunnel up` can run.
//!
//! `revoke` takes a device out of the server's configuration again. A
//! running server applies both changes when it is reloaded.
//!
//! # What an invite is worth
//!
//! An invite contains the device's private identity, so **whoever holds the
//! file can connect as that device**, and whoever created it has seen the
//! key. Treat it like a password: send it over a channel you trust, and
//! delete it once it has been used. For a key generated on the device, use
//! [`crate::invite::Enrollment`] to exchange only the public identities and configuration.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::{error::Error, fmt};

use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{
    ClientConfig, Config, ConfigError, Expiry, InterfaceConfig, RemoteServer, RoleConfig,
};
use crate::crypto::identity::{PRIVATE_IDENTITY_LENGTH, PrivateIdentity, PublicIdentity};
use crate::net::cidr::{IpCidr, Ipv4Cidr, Ipv4Interface, Ipv6Cidr, Ipv6Interface};
use crate::net::server_address::ServerAddress;
use crate::persistence::{self, directory_of};
use crate::runtime::key_files::{
    KeyFileError, load_private_identity, load_public_identity, write_identity,
    write_public_identity,
};

/// The newest invite format this version writes and reads: version 1 with
/// an IPv6 address for the device and IPv6 networks.
///
/// An invite without IPv6 is still written as [`IPV4_INVITE_VERSION`], so
/// that a device with an older program can use it.
pub const INVITE_VERSION: u32 = 2;

/// The invite format that carries IPv4 only, which every version reads.
pub const IPV4_INVITE_VERSION: u32 = 1;

/// File format for enrollment using a device-generated key.
pub const ENROLLMENT_VERSION: u32 = 3;

/// Directory, beside a server's configuration, that holds the public keys of
/// invited devices.
pub const PEERS_DIRECTORY: &str = "peers";

/// Longest device or network name.
pub const MAX_NAME_LENGTH: usize = 64;

/// Why an invite could not be created, read, accepted, or revoked.
#[derive(Debug)]
pub enum InviteError {
    /// A file could not be read, written, or removed.
    Io {
        /// File or directory the operation was for.
        path: PathBuf,
        /// What the operating system reported.
        source: io::Error,
    },
    /// A configuration is not valid.
    Config(ConfigError),
    /// A key file could not be read or written.
    Key(KeyFileError),
    /// The operating system could not supply randomness for a new identity.
    Random(getrandom::Error),
    /// The text is not an invite this version understands.
    Format(String),
    /// The request cannot be carried out as asked.
    Refused(String),
}

impl fmt::Display for InviteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(formatter, "{}: {source}", path.display()),
            Self::Config(error) => write!(formatter, "{error}"),
            Self::Key(error) => write!(formatter, "{error}"),
            Self::Random(error) => write!(formatter, "could not generate an identity: {error}"),
            Self::Format(reason) => write!(formatter, "not a usable invite: {reason}"),
            Self::Refused(reason) => write!(formatter, "{reason}"),
        }
    }
}

impl Error for InviteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Config(error) => Some(error),
            Self::Key(error) => Some(error),
            Self::Random(_) | Self::Format(_) | Self::Refused(_) => None,
        }
    }
}

impl From<ConfigError> for InviteError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error)
    }
}

impl From<KeyFileError> for InviteError {
    fn from(error: KeyFileError) -> Self {
        Self::Key(error)
    }
}

pub(crate) fn io_error(path: &Path) -> impl FnOnce(io::Error) -> InviteError + '_ {
    |source| InviteError::Io {
        path: path.to_owned(),
        source,
    }
}

pub(crate) fn refused(reason: impl Into<String>) -> InviteError {
    InviteError::Refused(reason.into())
}

/// What the device should do with its tunnel, chosen when it is invited.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InviteOptions {
    /// The address devices use to reach the server. Needed when the server
    /// listens on every address, such as `0.0.0.0:51820`, because that is
    /// not somewhere a device can send to.
    pub endpoint: Option<ServerAddress>,
    /// The name the device will know this network by, and the name of the
    /// files [`accept`] writes. Defaults to the configuration file's name
    /// without its extension.
    pub network: Option<String>,
    /// Send all of the device's traffic through the tunnel, not only
    /// traffic for the tunnel network: IPv4, and IPv6 when the server's
    /// tunnel has an IPv6 address.
    pub full_tunnel: bool,
    /// Resolvers for the device to use through the tunnel; needs
    /// `full_tunnel`.
    pub dns: Vec<Ipv4Addr>,
    /// Turn the device's kill switch on; needs `full_tunnel`.
    pub kill_switch: bool,
    /// When the server stops serving the device; `None` for never. The
    /// device stays in the configuration after that, unserved, until it is
    /// revoked.
    pub expires: Option<Expiry>,
}

/// Everything one device needs to join a network.
pub struct Invite<I = PrivateIdentity> {
    /// The network's name on the device.
    pub network: String,
    /// The device's name on the server.
    pub name: String,
    /// The device's address inside the tunnel.
    pub address: Ipv4Interface,
    /// The device's IPv6 address inside the tunnel, when the server's
    /// tunnel has one.
    pub address6: Option<Ipv6Interface>,
    /// Where the server is reached: an address, or a host name.
    pub endpoint: ServerAddress,
    /// Inner source networks the server may send from.
    pub allowed_ips: Vec<IpCidr>,
    /// Whether all traffic goes through the tunnel.
    pub full_tunnel: bool,
    /// Resolvers used through the tunnel.
    pub dns: Vec<Ipv4Addr>,
    /// Whether the kill switch is on.
    pub kill_switch: bool,
    /// The server's public identity, which the device pins.
    pub server: PublicIdentity,
    /// The device identity carried in the file.
    pub identity: I,
}

/// Client settings and public identities for a key generated on the device.
pub struct Enrollment(Invite<PublicIdentity>);

impl std::ops::Deref for Enrollment {
    type Target = Invite<PublicIdentity>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInvite {
    version: u32,
    network: String,
    name: String,
    address: String,
    #[serde(default)]
    address6: Option<String>,
    endpoint: String,
    allowed_ips: Vec<String>,
    #[serde(default)]
    full_tunnel: bool,
    #[serde(default)]
    dns: Vec<String>,
    #[serde(default)]
    kill_switch: bool,
    server_public_key: String,
    private_key: Option<String>,
    device_public_key: Option<String>,
}

impl Drop for RawInvite {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";

    let mut text = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }

    text
}

/// Decodes exactly `LENGTH` bytes of hexadecimal text.
fn unhex<const LENGTH: usize>(key: &str, text: &str) -> Result<[u8; LENGTH], InviteError> {
    let wrong = || InviteError::Format(format!("{key} is not {} hexadecimal digits", LENGTH * 2));
    let digits = text.as_bytes();
    let mut bytes = [0_u8; LENGTH];

    if digits.len() != LENGTH * 2 {
        return Err(wrong());
    }

    for (byte, [high, low]) in bytes.iter_mut().zip(digits.as_chunks::<2>().0) {
        let high = char::from(*high).to_digit(16).ok_or_else(wrong)?;
        let low = char::from(*low).to_digit(16).ok_or_else(wrong)?;

        *byte = (high * 16 + low) as u8;
    }

    Ok(bytes)
}

fn parse_field<T>(key: &str, text: &str) -> Result<T, InviteError>
where
    T: std::str::FromStr,
    T::Err: fmt::Display,
{
    text.parse()
        .map_err(|error| InviteError::Format(format!("{key}: {text:?}: {error}")))
}

/// Quotes each item and joins them as the inside of a TOML array.
fn quoted_list<T: fmt::Display>(items: &[T]) -> String {
    items
        .iter()
        .map(|item| format!("\"{item}\""))
        .collect::<Vec<_>>()
        .join(", ")
}

impl<I> Invite<I> {
    /// The legacy invite format this invite is written in: [`IPV4_INVITE_VERSION`] unless
    /// it carries anything of IPv6.
    fn legacy_version(&self) -> u32 {
        let ipv6 = self.address6.is_some()
            || self
                .allowed_ips
                .iter()
                .any(|network| matches!(network, IpCidr::V6(_)));

        if ipv6 {
            INVITE_VERSION
        } else {
            IPV4_INVITE_VERSION
        }
    }

    fn render(
        &self,
        version: u32,
        instructions: &str,
        key_name: &str,
        key: &str,
    ) -> Zeroizing<String> {
        let address6 = self
            .address6
            .map(|address6| format!("address6 = \"{address6}\"\n"))
            .unwrap_or_default();

        Zeroizing::new(format!(
            "# Quantunnel invite for \"{name}\" to join \"{network}\".\n\
             #\n\
             {instructions}\n\
             \n\
             version = {version}\n\
             network = \"{network}\"\n\
             name = \"{name}\"\n\
             address = \"{address}\"\n\
             {address6}endpoint = \"{endpoint}\"\n\
             allowed_ips = [{allowed_ips}]\n\
             full_tunnel = {full_tunnel}\n\
             dns = [{dns}]\n\
             kill_switch = {kill_switch}\n\
             server_public_key = \"{server}\"\n\
             {key_name} = \"{key}\"\n",
            name = self.name,
            network = self.network,
            address = self.address,
            endpoint = self.endpoint,
            allowed_ips = quoted_list(&self.allowed_ips),
            full_tunnel = self.full_tunnel,
            dns = quoted_list(&self.dns),
            kill_switch = self.kill_switch,
            server = hex(&self.server.to_bytes()),
        ))
    }

    fn with_identity<T>(self, identity: T) -> Invite<T> {
        Invite {
            network: self.network,
            name: self.name,
            address: self.address,
            address6: self.address6,
            endpoint: self.endpoint,
            allowed_ips: self.allowed_ips,
            full_tunnel: self.full_tunnel,
            dns: self.dns,
            kill_switch: self.kill_switch,
            server: self.server,
            identity,
        }
    }

    /// The client configuration this invite describes, with its key files
    /// in `directory`.
    pub fn client_config(&self, directory: &Path) -> Config {
        let files = JoinedFiles::new(directory, &self.network);

        Config {
            interface: InterfaceConfig {
                name: crate::config::DEFAULT_INTERFACE_NAME.to_owned(),
                address: self.address,
                address6: self.address6,
                private_key: files.private_key,
                listen: if !self.endpoint.is_ipv6() {
                    SocketAddr::from(([0_u8; 4], 0))
                } else {
                    SocketAddr::from(([0_u16; 8], 0))
                },
                status_socket: None,
                mtu: crate::config::DEFAULT_MTU,
            },
            role: RoleConfig::Client(ClientConfig {
                server: RemoteServer {
                    public_key: files.server_key,
                    endpoint: self.endpoint.clone(),
                    allowed_ips: self.allowed_ips.clone(),
                },
                full_tunnel: self.full_tunnel,
                dns: self.dns.clone(),
                block_ipv6: self.full_tunnel,
                kill_switch: self.kill_switch,
                allow_lan: false,
                renewal: None,
            }),
        }
    }
}

impl RawInvite {
    fn parse(text: &str) -> Result<Self, InviteError> {
        toml::from_str(text).map_err(|error| InviteError::Format(error.message().to_owned()))
    }

    fn settings(mut self) -> Result<Invite<()>, InviteError> {
        validate_name("network", &self.network).map_err(format_error)?;
        validate_name("name", &self.name).map_err(format_error)?;
        let invite = Invite {
            address: parse_field("address", &self.address)?,
            address6: self
                .address6
                .as_deref()
                .map(|text| parse_field("address6", text))
                .transpose()?,
            endpoint: parse_field("endpoint", &self.endpoint)?,
            allowed_ips: self
                .allowed_ips
                .iter()
                .map(|text| parse_field("allowed_ips", text))
                .collect::<Result<_, _>>()?,
            dns: self
                .dns
                .iter()
                .map(|text| parse_field("dns", text))
                .collect::<Result<_, _>>()?,
            network: std::mem::take(&mut self.network),
            name: std::mem::take(&mut self.name),
            full_tunnel: self.full_tunnel,
            kill_switch: self.kill_switch,
            server: decode_public_key("server_public_key", &self.server_public_key)?,
            identity: (),
        };
        if self.version < invite.legacy_version() {
            return Err(InviteError::Format(format!(
                "it says version {} and carries IPv6, which is version {INVITE_VERSION}",
                self.version
            )));
        }
        Ok(invite)
    }
}

fn decode_public_key(field: &str, value: &str) -> Result<PublicIdentity, InviteError> {
    PublicIdentity::from_bytes(&unhex(field, value)?)
        .map_err(|error| InviteError::Format(format!("{field}: {error}")))
}

fn save_text(path: &Path, text: &str) -> Result<(), InviteError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(io_error(path))?;
    let result = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all());
    if let Err(error) = result {
        let _ = fs::remove_file(path);
        return Err(io_error(path)(error));
    }
    Ok(())
}

impl Invite {
    /// The legacy invite format, version 1 for IPv4 or version 2 for IPv6.
    pub fn version(&self) -> u32 {
        self.legacy_version()
    }

    /// Serializes a legacy invite. The text contains the private key and is
    /// erased on drop.
    pub fn to_text(&self) -> Zeroizing<String> {
        let private = Zeroizing::new(hex(&*self.identity.to_bytes()));
        self.render(
            self.version(),
            "# This file contains a private key: treat it like a password.\n# On the device: sudo quantunnel join <this file>",
            "private_key",
            &private,
        )
    }

    /// Reads a legacy invite containing the device's private key.
    pub fn from_text(text: &str) -> Result<Self, InviteError> {
        let raw = RawInvite::parse(text)?;
        if !(IPV4_INVITE_VERSION..=INVITE_VERSION).contains(&raw.version) {
            return Err(InviteError::Format(format!(
                "it is version {}; a legacy invite must be version 1 or 2. For enrollment with a device-generated key use join --private-key",
                raw.version
            )));
        }
        if raw.device_public_key.is_some() {
            return Err(InviteError::Format(
                "a legacy invite cannot carry device_public_key".into(),
            ));
        }
        let private = raw
            .private_key
            .as_deref()
            .ok_or_else(|| InviteError::Format("missing private_key".into()))?;
        let mut key = Zeroizing::new(unhex::<PRIVATE_IDENTITY_LENGTH>("private_key", private)?);
        Ok(raw
            .settings()?
            .with_identity(PrivateIdentity::from_bytes(&mut key)))
    }

    /// Reads an invite file.
    pub fn load(path: &Path) -> Result<Self, InviteError> {
        let text = Zeroizing::new(fs::read_to_string(path).map_err(io_error(path))?);
        Self::from_text(&text)
    }

    /// Saves a legacy invite as a new owner-only file.
    pub fn save(&self, path: &Path) -> Result<(), InviteError> {
        save_text(path, &self.to_text())
    }

    /// Atomically saves a private invite, replacing an existing directory
    /// entry only after the new file has been written and synced. Use this
    /// after explicit overwrite approval. [Self::save] refuses to overwrite.
    pub fn save_replacing(&self, path: &Path) -> Result<(), InviteError> {
        let text = self.to_text();
        persistence::replace(path, &text, 0o600).map_err(io_error(path))?;
        // Publication succeeded. A directory sync failure cannot undo it.
        if let Err(error) = persistence::sync_directory(directory_of(path)) {
            log::warn!("{} saved, durability uncertain: {error}", path.display());
        }
        Ok(())
    }
}

impl Enrollment {
    /// Serializes the public enrollment file.
    pub fn to_text(&self) -> Zeroizing<String> {
        self.render(
            ENROLLMENT_VERSION,
            "# Verify the server identity before joining.\n# On the device: sudo quantunnel join <this file> --private-key <local key>",
            "device_public_key",
            &hex(&self.identity.to_bytes()),
        )
    }

    /// Reads enrollment settings for a device-generated key.
    pub fn from_text(text: &str) -> Result<Self, InviteError> {
        let raw = RawInvite::parse(text)?;
        if raw.version != ENROLLMENT_VERSION || raw.private_key.is_some() {
            return Err(InviteError::Format(
                "expected a version 3 enrollment without a private key".into(),
            ));
        }
        let public = raw
            .device_public_key
            .as_deref()
            .ok_or_else(|| InviteError::Format("missing device_public_key".into()))?;
        let identity = decode_public_key("device_public_key", public)?;
        Ok(Self(raw.settings()?.with_identity(identity)))
    }

    /// Reads the public enrollment file.
    pub fn load(path: &Path) -> Result<Self, InviteError> {
        let text = Zeroizing::new(fs::read_to_string(path).map_err(io_error(path))?);
        Self::from_text(&text)
    }

    /// Saves the enrollment as a new file.
    pub fn save(&self, path: &Path) -> Result<(), InviteError> {
        save_text(path, &self.to_text())
    }

    /// Pairs the settings with the matching private key on the device.
    pub fn bind(self, identity: PrivateIdentity) -> Result<Invite, InviteError> {
        if identity.public() != &self.identity {
            return Err(refused(
                "the local private key does not match this enrollment",
            ));
        }
        Ok(self.0.with_identity(identity))
    }
}

fn format_error(error: InviteError) -> InviteError {
    InviteError::Format(error.to_string())
}

/// Accepts a name that is safe as a file name and inside a TOML string.
pub(crate) fn validate_name(what: &str, name: &str) -> Result<(), InviteError> {
    let acceptable =
        |character: char| character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.');

    if name.is_empty() || name.len() > MAX_NAME_LENGTH {
        return Err(refused(format!(
            "the {what} {name:?} must be 1 to {MAX_NAME_LENGTH} characters"
        )));
    }

    if !name.chars().all(acceptable) || name.starts_with('.') {
        return Err(refused(format!(
            "the {what} {name:?} may contain only letters, digits, '_', '-' and '.', and may \
             not start with '.'"
        )));
    }

    Ok(())
}

/// Returns the first host address of `interface`'s network that is neither
/// the interface's own address nor inside any of `taken`.
///
/// The network and broadcast addresses are never returned. `None` means the
/// network is full.
pub fn next_free_address(interface: Ipv4Interface, taken: &[Ipv4Cidr]) -> Option<Ipv4Addr> {
    let network = interface.network();
    let first = u32::from(network.network());
    let size = 1_u64 << (32 - u32::from(network.prefix_length()));

    // Offset 0 is the network address and the last one is broadcast.
    (1..size.saturating_sub(1))
        .map(|offset| Ipv4Addr::from(first + offset as u32))
        .find(|candidate| {
            *candidate != interface.address()
                && !taken.iter().any(|network| network.contains(*candidate))
        })
}

/// Returns an address for a device in `interface`'s IPv6 network: the one
/// whose host number is `host`, or failing that the next free one, going
/// up and then around to the lowest. Free means neither the interface's
/// own address nor inside any of `taken`.
///
/// With `host` the device's number in the IPv4 network, a device's two
/// addresses end alike: `10.210.0.7` and `fd00:210::7`. A number the
/// network is too small for counts as 1. `None` means nothing was free
/// within the few thousand addresses looked at, or the network has none.
pub fn next_free_address6(
    interface: Ipv6Interface,
    taken: &[Ipv6Cidr],
    host: u32,
) -> Option<Ipv6Addr> {
    /// How many addresses to look at. Those taken by hand are few.
    const TRIES: usize = 1 << 16;

    let network = interface.network();
    let host_bits = 128 - u32::from(network.prefix_length());
    let first = network.network().to_bits();
    // One past the largest host number; a network of everything has none.
    let end = 1_u128.checked_shl(host_bits).unwrap_or(u128::MAX);
    let start = match u128::from(host) {
        host if host == 0 || host >= end => 1,
        host => host,
    };

    (start..end)
        .chain(1..start)
        .take(TRIES)
        .map(|number| Ipv6Addr::from_bits(first | number))
        .find(|candidate| {
            *candidate != interface.address()
                && !taken.iter().any(|network| network.contains(*candidate))
        })
}

// A rename replaces the configuration inode. Lock the stable directory
// instead, which also covers the peers/ directory shared by these servers.
// Never block the daemon's request loop waiting on another administrator.
fn lock_directory(path: &Path) -> Result<fs::File, InviteError> {
    let directory = directory_of(path);
    let lock = fs::File::open(directory).map_err(io_error(directory))?;
    lock.try_lock().map_err(|error| match error {
        fs::TryLockError::WouldBlock => refused(format!(
            "{} is busy with another edit, retry the request",
            directory.display()
        )),
        fs::TryLockError::Error(source) => io_error(directory)(source),
    })?;
    Ok(lock)
}

fn replace_file(path: &Path, text: &str) -> Result<(), InviteError> {
    let mode = fs::metadata(path)
        .map_err(io_error(path))?
        .permissions()
        .mode();
    persistence::replace(path, text, mode).map_err(io_error(path))
}

fn load_server(config_path: &Path) -> Result<(Config, String), InviteError> {
    let text = fs::read_to_string(config_path).map_err(io_error(config_path))?;
    let config = Config::from_toml(&text, directory_of(config_path))?;

    if !matches!(config.role, RoleConfig::Server(_)) {
        return Err(refused(format!(
            "{} is a client's configuration; invites are created on the server",
            config_path.display()
        )));
    }

    Ok((config, text))
}

/// Invites a device called `name` to the server described by `config_path`.
///
/// The device gets the first free address of the server's tunnel network
/// and a new identity. When the server's tunnel has an IPv6 address the
/// device gets one too, with the same host number where that is free. Its public key is written to the `peers` directory
/// beside the configuration, and a `[[peer]]` block is appended to the
/// configuration file, leaving everything already in the file as it was.
/// If any step fails the server's files are left as they were.
///
/// A running server does not know the device until it is reloaded.
pub fn create(
    config_path: &Path,
    name: &str,
    options: &InviteOptions,
) -> Result<Invite, InviteError> {
    let identity = PrivateIdentity::generate().map_err(InviteError::Random)?;
    let settings = create_enrollment(config_path, name, options, identity.public().clone())?;
    Ok(settings.0.with_identity(identity))
}

/// Enrolls a device using the public half of a key generated on that device.
pub fn create_enrollment(
    config_path: &Path,
    name: &str,
    options: &InviteOptions,
    identity: PublicIdentity,
) -> Result<Enrollment, InviteError> {
    let lock = lock_directory(config_path)?;
    enroll_locked(config_path, name, options, identity, &lock)
}

/// Enroll a device and save its file under one directory lock. A supplied
/// public key produces a public enrollment, otherwise a legacy invite.
/// If saving fails, remove the new peer before another edit can start.
pub fn create_and_save(
    config_path: &Path,
    name: &str,
    options: &InviteOptions,
    public_key: Option<PublicIdentity>,
    output: &Path,
) -> Result<Enrollment, InviteError> {
    let lock = lock_directory(config_path)?;
    let (saved, enrollment) = match public_key {
        Some(key) => {
            let enrollment = enroll_locked(config_path, name, options, key, &lock)?;
            (enrollment.save(output), enrollment)
        }
        None => {
            let private = PrivateIdentity::generate().map_err(InviteError::Random)?;
            let public = private.public().clone();
            let settings = enroll_locked(config_path, name, options, public.clone(), &lock)?;
            let invite = settings.0.with_identity(private);
            (
                invite.save(output),
                Enrollment(invite.with_identity(public)),
            )
        }
    };
    if let Err(error) = saved {
        if let Err(rollback) = revoke_locked(config_path, name, &lock) {
            return Err(refused(format!(
                "{error}. Check device {name} because rollback failed: {rollback}"
            )));
        }
        return Err(error);
    }
    Ok(enrollment)
}

fn enroll_locked(
    config_path: &Path,
    name: &str,
    options: &InviteOptions,
    identity: PublicIdentity,
    lock: &fs::File,
) -> Result<Enrollment, InviteError> {
    validate_name("device name", name)?;

    let (config, original) = load_server(config_path)?;
    let RoleConfig::Server(server) = &config.role else {
        unreachable!("load_server returns only server configurations");
    };
    let network = match &options.network {
        Some(network) => network.clone(),
        None => config_path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default()
            .to_owned(),
    };

    validate_name("network name", &network)?;

    if server.peers.iter().any(|peer| peer.name == name) {
        return Err(refused(format!(
            "the server already has a peer called {name:?}"
        )));
    }

    // What was said now, then what the server's file says, then the
    // address it listens on if that is one a device could use.
    let endpoint = match options.endpoint.clone().or_else(|| server.endpoint.clone()) {
        Some(endpoint) => endpoint,
        None if !config.interface.listen.ip().is_unspecified() => config.interface.listen.into(),
        None => {
            return Err(refused(format!(
                "the server listens on {}, which is not an address a device can reach; say \
                 where devices find the server, for example --endpoint 203.0.113.10:{}, or \
                 set endpoint in the [server] section of its configuration",
                config.interface.listen,
                config.interface.listen.port()
            )));
        }
    };
    let allowed = || server.peers.iter().flat_map(|peer| peer.allowed_ips.iter());
    let taken: Vec<Ipv4Cidr> = allowed()
        .filter_map(|network| match network {
            IpCidr::V4(network) => Some(*network),
            IpCidr::V6(_) => None,
        })
        .collect();
    let taken6: Vec<Ipv6Cidr> = allowed()
        .filter_map(|network| match network {
            IpCidr::V4(_) => None,
            IpCidr::V6(network) => Some(*network),
        })
        .collect();
    let address = next_free_address(config.interface.address, &taken).ok_or_else(|| {
        refused(format!(
            "no address is free in {}",
            config.interface.address.network()
        ))
    })?;
    let prefix_length = config.interface.address.prefix_length();
    let address6 = match config.interface.address6 {
        Some(server6) => {
            let host = u32::from(address) - u32::from(config.interface.address.network().network());
            let device6 = next_free_address6(server6, &taken6, host)
                .ok_or_else(|| refused(format!("no address is free in {}", server6.network())))?;
            let text = format!("{device6}/{}", server6.prefix_length());

            Some((
                device6,
                text.parse::<Ipv6Interface>()
                    .map_err(|error| refused(format!("{text}: {error}")))?,
                server6.network(),
            ))
        }
        None => None,
    };
    let everywhere = |text: &str| -> Result<IpCidr, InviteError> {
        text.parse()
            .map_err(|error| refused(format!("{text}: {error}")))
    };
    let mut allowed_ips = if options.full_tunnel {
        vec![everywhere("0.0.0.0/0")?]
    } else {
        vec![IpCidr::V4(config.interface.address.network())]
    };

    if let Some((_, _, network6)) = address6 {
        allowed_ips.push(if options.full_tunnel {
            everywhere("::/0")?
        } else {
            IpCidr::V6(network6)
        });
    }

    let server_identity = load_private_identity(&config.interface.private_key)?;
    let invite = Invite {
        network,
        name: name.to_owned(),
        address: format!("{address}/{prefix_length}")
            .parse()
            .map_err(|error| refused(format!("{address}/{prefix_length}: {error}")))?,
        address6: address6.map(|(_, interface, _)| interface),
        endpoint,
        allowed_ips,
        full_tunnel: options.full_tunnel,
        dns: options.dns.clone(),
        kill_switch: options.kill_switch,
        server: server_identity.public().clone(),
        identity,
    };

    if invite.server == invite.identity {
        return Err(refused("the server cannot be enrolled as its own peer"));
    }
    for peer in &server.peers {
        if load_public_identity(&peer.public_key)? == invite.identity {
            return Err(refused(format!(
                "{} already uses this public key",
                peer.name
            )));
        }
    }

    // The device's side must be a configuration it can actually run.
    invite.client_config(Path::new("")).validate()?;

    let directory = directory_of(config_path);
    let peers_directory = directory.join(PEERS_DIRECTORY);
    let public_key = peers_directory.join(format!("{name}.pub"));

    fs::create_dir_all(&peers_directory).map_err(io_error(&peers_directory))?;
    write_public_identity(&invite.identity, &public_key)?;

    let separator = if original.is_empty() || original.ends_with("\n\n") {
        ""
    } else if original.ends_with('\n') {
        "\n"
    } else {
        "\n\n"
    };
    let own6 = address6
        .map(|(device6, _, _)| format!(", \"{device6}/128\""))
        .unwrap_or_default();
    // A date and time of TOML's own, so it reads as one in the file.
    let expires = options
        .expires
        .map(|expiry| format!("expires     = {expiry}\n"))
        .unwrap_or_default();
    let updated = format!(
        "{original}{separator}[[peer]]\n\
         name        = \"{name}\"\n\
         public_key  = \"{PEERS_DIRECTORY}/{name}.pub\"\n\
         allowed_ips = [\"{address}/32\"{own6}]\n\
         {expires}"
    );

    // Checked before it replaces the file the server starts from.
    let checked = persistence::sync_directory(&peers_directory)
        .map_err(io_error(&peers_directory))
        .and_then(|()| lock.sync_all().map_err(io_error(directory)))
        .and_then(|()| Config::from_toml(&updated, directory).map_err(InviteError::from))
        .and_then(|_| replace_file(config_path, &updated));

    if let Err(error) = checked {
        let _ = fs::remove_file(&public_key);

        return Err(error);
    }

    // The new configuration already names this key. A late sync failure
    // cannot be handled by deleting it or discarding the device's invite.
    if let Err(error) = lock.sync_all() {
        log::warn!(
            "{} updated, durability uncertain: {error}",
            config_path.display()
        );
    }
    Ok(Enrollment(invite))
}

/// Splits configuration text into the part before the first table that
/// follows `start`, and the rest. A table starts at a line beginning with
/// `[`.
fn block_end(lines: &[&str], start: usize) -> usize {
    lines[start + 1..]
        .iter()
        .position(|line| line.trim_start().starts_with('['))
        .map_or(lines.len(), |offset| start + 1 + offset)
}

/// Removes the `[[peer]]` block named `name` from configuration text.
///
/// Returns `None` if there is no such block. Everything else, comments
/// included, is kept as written.
fn without_peer(text: &str, name: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Block {
        peer: Vec<Named>,
    }

    #[derive(Deserialize)]
    struct Named {
        name: Option<String>,
    }

    let lines: Vec<&str> = text.lines().collect();
    let (start, end) = lines.iter().enumerate().find_map(|(start, line)| {
        if line.trim() != "[[peer]]" {
            return None;
        }

        let end = block_end(&lines, start);
        let block: Block = toml::from_str(&lines[start..end].join("\n")).ok()?;

        (block.peer.first()?.name.as_deref() == Some(name)).then_some((start, end))
    })?;

    // Blank lines and comments at the end of the block sit above the next
    // table and stay with it.
    let mut end = end;

    while end > start + 1 {
        let line = lines[end - 1].trim_start();

        if line.is_empty() || line.starts_with('#') {
            end -= 1;
        } else {
            break;
        }
    }

    // The blank line that separated the block from what came before goes
    // with it, unless that would join two things that were apart.
    let mut start = start;
    let blank = |index: usize| lines[index].trim().is_empty();

    if start > 0 && blank(start - 1) && (end == lines.len() || blank(end)) {
        start -= 1;
    }

    let mut kept: Vec<&str> = lines[..start].to_vec();

    kept.extend_from_slice(&lines[end..]);

    let mut result = kept.join("\n");

    if !result.is_empty() {
        result.push('\n');
    }

    Some(result)
}

/// Takes the peer called `name` out of the server configuration at
/// `config_path`.
///
/// Its `[[peer]]` block is removed from the file and, if its public key is
/// in the `peers` directory beside the configuration, so is the key. Every
/// other line of the file is kept. A running server keeps serving the peer
/// until it is reloaded.
pub fn revoke(config_path: &Path, name: &str) -> Result<(), InviteError> {
    let lock = lock_directory(config_path)?;
    revoke_locked(config_path, name, &lock)
}

fn revoke_locked(config_path: &Path, name: &str, lock: &fs::File) -> Result<(), InviteError> {
    let (config, original) = load_server(config_path)?;
    let RoleConfig::Server(server) = &config.role else {
        unreachable!("load_server returns only server configurations");
    };
    let peer = server
        .peers
        .iter()
        .find(|peer| peer.name == name)
        .ok_or_else(|| refused(format!("the server has no peer called {name:?}")))?;
    let directory = directory_of(config_path);
    let updated = without_peer(&original, name).ok_or_else(|| {
        refused(format!(
            "could not find the [[peer]] block of {name:?} in {}; remove it by hand",
            config_path.display()
        ))
    })?;
    let after = Config::from_toml(&updated, directory)?;
    let RoleConfig::Server(remaining) = &after.role else {
        return Err(refused("the configuration is no longer a server's"));
    };

    // The edit must have removed exactly this peer and nothing else.
    if remaining.peers.len() + 1 != server.peers.len()
        || remaining.peers.iter().any(|other| other.name == name)
    {
        return Err(refused(format!(
            "removing {name:?} from {} would change other peers; remove it by hand",
            config_path.display()
        )));
    }

    replace_file(config_path, &updated)?;
    // Keep the key until the configuration that removed it is durable.
    lock.sync_all().map_err(|error| {
        refused(format!(
            "{name} removed from {}, durability uncertain, public key retained: {error}",
            config_path.display()
        ))
    })?;

    // Only a key this module put there is removed with the peer.
    if peer.public_key.parent() == Some(directory.join(PEERS_DIRECTORY).as_path()) {
        match fs::remove_file(&peer.public_key) {
            Ok(()) => {
                let peers = directory.join(PEERS_DIRECTORY);
                persistence::sync_directory(&peers).map_err(io_error(&peers))?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(&peer.public_key)(error)),
        }
    }

    Ok(())
}

/// The files [`accept`] writes for a network called `network`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedFiles {
    /// The configuration to give to `quantunnel up`.
    pub config: PathBuf,
    /// The device's private identity.
    pub private_key: PathBuf,
    /// The device's public identity.
    pub public_key: PathBuf,
    /// The server's public identity.
    pub server_key: PathBuf,
}

impl JoinedFiles {
    /// Where the files of a network called `network` are in `directory`,
    /// whether or not they exist.
    pub fn new(directory: &Path, network: &str) -> Self {
        Self {
            config: directory.join(format!("{network}.toml")),
            private_key: directory.join(format!("{network}.key")),
            public_key: directory.join(format!("{network}.pub")),
            server_key: directory.join(format!("{network}-server.pub")),
        }
    }

    fn all(&self) -> [&Path; 4] {
        [
            &self.config,
            &self.private_key,
            &self.public_key,
            &self.server_key,
        ]
    }
}

/// Turns an invite into a configuration and key files in `directory`,
/// creating the directory if it does not exist.
///
/// Nothing is overwritten: if any of the files exists, nothing is written.
/// If a step fails, the files already written are removed. The returned
/// configuration has been loaded and checked together with its keys.
pub fn accept(invite: &Invite, directory: &Path) -> Result<JoinedFiles, InviteError> {
    validate_name("network", &invite.network)?;
    validate_name("device", &invite.name)?;
    let files = JoinedFiles::new(directory, &invite.network);

    invite.client_config(directory).validate()?;

    if let Some(existing) = files.all().into_iter().find(|path| path.exists()) {
        return Err(refused(format!(
            "{} already exists; this device has already joined \"{}\", or choose another \
             directory",
            existing.display(),
            invite.network
        )));
    }

    fs::create_dir_all(directory).map_err(io_error(directory))?;

    let written = write_joined(invite, &files, directory);

    if written.is_err() {
        for path in files.all() {
            let _ = fs::remove_file(path);
        }
    }

    written.map(|()| files)
}

fn write_joined(invite: &Invite, files: &JoinedFiles, directory: &Path) -> Result<(), InviteError> {
    let client = if invite.full_tunnel || invite.kill_switch || !invite.dns.is_empty() {
        format!(
            "\n[client]\n\
             full_tunnel = {}\n\
             dns         = [{}]\n\
             kill_switch = {}\n",
            invite.full_tunnel,
            quoted_list(&invite.dns),
            invite.kill_switch
        )
    } else {
        String::new()
    };
    let text = format!(
        "# Written by `quantunnel join` from the invite for \"{name}\".\n\
         # Start it with:  sudo quantunnel up {network}.toml\n\
         \n\
         [interface]\n\
         role        = \"client\"\n\
         address     = \"{address}\"\n\
         {address6}private_key = \"{network}.key\"\n\
         \n\
         [peer]\n\
         public_key  = \"{network}-server.pub\"\n\
         endpoint    = \"{endpoint}\"\n\
         allowed_ips = [{allowed_ips}]\n\
         {client}",
        name = invite.name,
        network = invite.network,
        address = invite.address,
        address6 = invite
            .address6
            .map(|address6| format!("address6    = \"{address6}\"\n"))
            .unwrap_or_default(),
        endpoint = invite.endpoint,
        allowed_ips = quoted_list(&invite.allowed_ips),
    );

    write_identity(&invite.identity, &files.private_key, &files.public_key)?;
    write_public_identity(&invite.server, &files.server_key)?;

    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&files.config)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .map_err(io_error(&files.config))?;

    // What was written must be what the tunnel will accept.
    let config = Config::load(&files.config)?;
    let server = load_public_identity(&files.server_key)?;
    let identity = load_private_identity(&files.private_key)?;

    if server.id() != invite.server.id() || identity.public().id() != invite.identity.public().id()
    {
        return Err(refused("the key files do not match the invite"));
    }

    if config != invite.client_config(directory) {
        return Err(refused(
            "the configuration that was written does not match the invite",
        ));
    }

    Ok(())
}

/// Removes what [`accept`] wrote for `network` from `directory`: the device
/// leaves the network.
///
/// The server still knows the device until it is revoked there. A
/// configuration that is not a client's is refused, so a server's files are
/// never removed this way; one that cannot be read at all is removed, since
/// it is of no other use.
pub fn leave(directory: &Path, network: &str) -> Result<(), InviteError> {
    validate_name("network", network)?;

    let files = JoinedFiles::new(directory, network);

    if !files.config.exists() {
        return Err(refused(format!(
            "this device has not joined a network called {network:?}: {} does not exist",
            files.config.display()
        )));
    }

    if let Ok(config) = Config::load(&files.config)
        && matches!(config.role, RoleConfig::Server(_))
    {
        return Err(refused(format!(
            "{} is a server's configuration, not a network this device joined",
            files.config.display()
        )));
    }

    // The private key first: if anything is left behind, it is not that.
    for path in [
        &files.private_key,
        &files.public_key,
        &files.server_key,
        &files.config,
    ] {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(path)(error)),
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests;
