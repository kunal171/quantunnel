//! Installs and removes Linux routes required by a full tunnel.
//!
//! The VPN peer bypass is installed before the split-default routes so the
//! encrypted UDP transport cannot accidentally enter its own tunnel.

use crate::{
    net::full_tunnel::FullTunnelPlan,
    platform::linux::route_discovery::{LinuxRouteError, PhysicalRoute},
};
use std::{net::Ipv4Addr, process::Command};

// A dedicated protocol identifies routes Quantunnel can safely reuse after a crash.
const ROUTE_PROTOCOL: &str = "242";
const BYPASS_METRIC: u64 = 42760;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteSpec {
    /// `-4` or `-6`, as `ip` takes it.
    family: &'static str,
    destination: String,
    gateway: Option<Ipv4Addr>,
    interface: String,
    bypass: bool,
}

impl RouteSpec {
    fn arguments(&self, action: &str) -> Vec<String> {
        let mut arguments = vec![
            self.family.to_owned(),
            "route".to_owned(),
            action.to_owned(),
            self.destination.clone(),
        ];

        if let Some(gateway) = self.gateway {
            arguments.push("via".to_owned());
            arguments.push(gateway.to_string());
        }

        arguments.push("dev".to_owned());
        arguments.push(self.interface.clone());
        arguments.extend(["proto".to_owned(), ROUTE_PROTOCOL.to_owned()]);
        if self.bypass {
            arguments.extend(["metric".to_owned(), BYPASS_METRIC.to_string()]);
        }

        arguments
    }
}

fn route_specs(
    plan: &FullTunnelPlan,
    physical_route: &PhysicalRoute,
    tunnel_interface: &str,
) -> Vec<RouteSpec> {
    let mut routes = vec![RouteSpec {
        family: "-4",
        destination: format!("{}/32", plan.peer_bypass()),
        gateway: physical_route.gateway(),
        interface: physical_route.interface().to_owned(),
        bypass: true,
    }];

    routes.extend(plan.tunnel_routes().iter().map(|route| RouteSpec {
        family: "-4",
        destination: route.to_string(),
        gateway: None,
        interface: tunnel_interface.to_owned(),
        bypass: false,
    }));
    routes.extend(
        plan.ipv6_routes()
            .into_iter()
            .flatten()
            .map(|route| RouteSpec {
                family: "-6",
                destination: route.to_string(),
                gateway: None,
                interface: tunnel_interface.to_owned(),
                bypass: false,
            }),
    );

    routes
}

fn run_route_command(action: &str, route: &RouteSpec) -> Result<(), LinuxRouteError> {
    let arguments = route.arguments(action);
    let output = Command::new("ip").args(&arguments).output()?;

    if !output.status.success() {
        return Err(LinuxRouteError::CommandFailed(format!(
            "ip {}: {}",
            arguments.join(" "),
            String::from_utf8_lossy(&output.stderr).trim(),
        )));
    }

    Ok(())
}

fn route_operation(action: &str, route: &RouteSpec) -> Result<(), LinuxRouteError> {
    let result = run_route_command(action, route);
    if result.is_ok() || action != "add" || !route.bypass {
        return result;
    }

    // Only adopt a leftover bypass with our protocol, metric, device and
    // gateway. In particular, never replace a route configured by the user.
    let output = Command::new("ip")
        .args([
            "-j",
            route.family,
            "route",
            "show",
            "exact",
            &route.destination,
            "proto",
            ROUTE_PROTOCOL,
        ])
        .output()?;
    if output.status.success() {
        let entries = serde_json::from_slice::<Vec<serde_json::Value>>(&output.stdout);
        let gateway = route.gateway.map(|address| address.to_string());
        if entries.is_ok_and(|entries| {
            entries.iter().any(|entry| {
                entry["dev"].as_str() == Some(route.interface.as_str())
                    && entry["gateway"].as_str() == gateway.as_deref()
                    && entry["metric"].as_u64() == Some(BYPASS_METRIC)
                    && entry.get("nexthops").is_none()
            })
        }) {
            return Ok(());
        }
    }
    result
}

fn apply_with<F>(routes: Vec<RouteSpec>, mut execute: F) -> Result<Vec<RouteSpec>, LinuxRouteError>
where
    F: FnMut(&str, &RouteSpec) -> Result<(), LinuxRouteError>,
{
    let mut installed = Vec::new();

    for route in routes {
        if let Err(error) = execute("add", &route) {
            for installed_route in installed.iter().rev() {
                let _ = execute("del", installed_route);
            }

            return Err(error);
        }

        installed.push(route);
    }

    Ok(installed)
}

fn remove_with<F>(routes: &mut Vec<RouteSpec>, mut execute: F) -> Result<(), LinuxRouteError>
where
    F: FnMut(&str, &RouteSpec) -> Result<(), LinuxRouteError>,
{
    let mut failed_routes = Vec::new();
    let mut first_error = None;

    while let Some(route) = routes.pop() {
        if let Err(error) = execute("del", &route) {
            if first_error.is_none() {
                first_error = Some(error);
            }

            failed_routes.push(route);
        }
    }

    // Restore installation order so another cleanup attempt still runs backward.
    failed_routes.reverse();
    *routes = failed_routes;

    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Owns the Linux routes installed for an active full-tunnel connection.
#[derive(Debug)]
pub struct InstalledFullTunnelRoutes {
    routes: Vec<RouteSpec>,
}

impl InstalledFullTunnelRoutes {
    /// Installs the peer bypass followed by both split-default routes.
    pub fn install(
        plan: &FullTunnelPlan,
        physical_route: &PhysicalRoute,
        tunnel_interface: &str,
    ) -> Result<Self, LinuxRouteError> {
        let routes = route_specs(plan, physical_route, tunnel_interface);
        let routes = apply_with(routes, route_operation)?;

        Ok(Self { routes })
    }

    /// Removes installed routes in reverse installation order.
    pub fn remove(&mut self) -> Result<(), LinuxRouteError> {
        remove_with(&mut self.routes, run_route_command)
    }
}

impl Drop for InstalledFullTunnelRoutes {
    fn drop(&mut self) {
        let _ = remove_with(&mut self.routes, run_route_command);
    }
}

#[cfg(test)]
mod tests {
    use super::{RouteSpec, apply_with, remove_with, route_specs};
    use crate::net::full_tunnel::FullTunnelPlan;
    use crate::platform::linux::route_discovery::{LinuxRouteError, PhysicalRoute};
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn ipv6_routes_follow_the_ipv4_ones_and_only_when_planned() {
        let physical = PhysicalRoute {
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            interface: "wlan0".to_owned(),
        };
        let plan = FullTunnelPlan::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))).unwrap();
        let commands = |plan: &FullTunnelPlan| -> Vec<String> {
            route_specs(plan, &physical, "qtun0")
                .iter()
                .map(|route| route.arguments("add").join(" "))
                .collect()
        };
        let ipv4 = [
            "-4 route add 203.0.113.10/32 via 192.168.1.1 dev wlan0 proto 242 metric 42760",
            "-4 route add 0.0.0.0/1 dev qtun0 proto 242",
            "-4 route add 128.0.0.0/1 dev qtun0 proto 242",
        ];

        assert_eq!(commands(&plan), ipv4);

        let with_ipv6 = commands(&plan.with_ipv6());

        assert_eq!(with_ipv6[..3], ipv4);
        assert_eq!(
            with_ipv6[3..],
            [
                "-6 route add ::/1 dev qtun0 proto 242",
                "-6 route add 8000::/1 dev qtun0 proto 242"
            ]
        );
    }

    #[test]
    fn rolls_back_successful_routes_when_a_later_addition_fails() {
        let routes = vec![
            RouteSpec {
                family: "-4",
                destination: "203.0.113.10/32".to_owned(),
                gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
                interface: "wlan0".to_owned(),
                bypass: true,
            },
            RouteSpec {
                family: "-4",
                destination: "0.0.0.0/1".to_owned(),
                gateway: None,
                interface: "qtun0".to_owned(),
                bypass: false,
            },
            RouteSpec {
                family: "-4",
                destination: "128.0.0.0/1".to_owned(),
                gateway: None,
                interface: "qtun0".to_owned(),
                bypass: false,
            },
        ];

        let mut calls = Vec::new();
        let mut additions = 0;

        let result = apply_with(routes, |action, route| {
            calls.push((action.to_owned(), route.destination.clone()));

            if action == "add" {
                additions += 1;

                if additions == 3 {
                    return Err(LinuxRouteError::CommandFailed(
                        "simulated failure".to_owned(),
                    ));
                }
            }

            Ok(())
        });

        assert!(result.is_err());
        assert_eq!(
            calls,
            vec![
                ("add".to_owned(), "203.0.113.10/32".to_owned()),
                ("add".to_owned(), "0.0.0.0/1".to_owned()),
                ("add".to_owned(), "128.0.0.0/1".to_owned()),
                ("del".to_owned(), "0.0.0.0/1".to_owned()),
                ("del".to_owned(), "203.0.113.10/32".to_owned()),
            ],
        );
    }

    #[test]
    fn removes_routes_in_reverse_installation_order() {
        let mut routes = vec![
            RouteSpec {
                family: "-4",
                destination: "203.0.113.10/32".to_owned(),
                gateway: None,
                interface: "eth0".to_owned(),
                bypass: true,
            },
            RouteSpec {
                family: "-4",
                destination: "0.0.0.0/1".to_owned(),
                gateway: None,
                interface: "qtun0".to_owned(),
                bypass: false,
            },
        ];
        let mut deleted = Vec::new();

        remove_with(&mut routes, |action, route| {
            deleted.push((action.to_owned(), route.destination.clone()));
            Ok(())
        })
        .unwrap();

        assert!(routes.is_empty());
        assert_eq!(
            deleted,
            vec![
                ("del".to_owned(), "0.0.0.0/1".to_owned()),
                ("del".to_owned(), "203.0.113.10/32".to_owned()),
            ],
        );
    }
}
