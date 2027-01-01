use std::net::IpAddr;

use super::{
    EndpointFacts, Finding, FirewallFacts, Ipv6Facts, Level, ServerFacts, Service, examine,
    read_ufw_status, worst,
};
use crate::runtime::StatusReport;
use crate::runtime::status::{PeerReport, ServerReport, TrafficReport};
use crate::setup::HostFirewall;

/// A running server's report: datagrams arrived, and for each device
/// whether it is connected now.
fn report(arrived: u64, devices: &[bool]) -> StatusReport {
    StatusReport {
        renewal: None,
        version: "test".to_owned(),
        role: "server".to_owned(),
        interface: "qtun0".to_owned(),
        identity: "ab".repeat(32),
        listen: "0.0.0.0:51820".parse().unwrap(),
        uptime_seconds: 3_725,
        peers: devices
            .iter()
            .enumerate()
            .map(|(index, connected)| PeerReport {
                name: format!("device{index}"),
                identity: "01".repeat(32),
                state: if *connected {
                    "established"
                } else {
                    "handshaking"
                }
                .to_owned(),
                endpoint: None,
                traffic: TrafficReport {
                    seconds_since_handshake: connected.then_some(5),
                    ..TrafficReport::default()
                },
            })
            .collect(),
        server: Some(ServerReport {
            pending_handshakes: 0,
            under_load: false,
            datagrams_received: arrived,
        }),
    }
}

fn endpoint(text: &str, local: bool) -> EndpointFacts {
    let configured: crate::net::server_address::ServerAddress = text.parse().unwrap();
    let address = configured.address().unwrap().ip();

    EndpointFacts {
        configured,
        address: Ok(address),
        local,
    }
}

/// Addresses here are ordinary public ones: the documentation ranges are
/// not addresses the internet can reach, and are judged so.
///
/// A rented machine as setup leaves it, with one device connected: nothing
/// to complain about.
fn healthy() -> ServerFacts {
    ServerFacts {
        name: "vpn".to_owned(),
        reference: "vpn".to_owned(),
        port: 51820,
        interface: "qtun0".to_owned(),
        nat: true,
        devices: 1,
        endpoint: Some(endpoint("45.76.10.20:51820", false)),
        service: Service::Running { enabled: true },
        report: Some(report(40, &[true])),
        forwarding: Some(true),
        translation: Some(true),
        ipv6: None,
        firewalls: Vec::new(),
        privileged: true,
    }
}

/// A healthy server on which nothing has arrived, behind `firewall`.
fn silent(firewall: Option<FirewallFacts>) -> ServerFacts {
    ServerFacts {
        report: Some(report(0, &[false])),
        firewalls: firewall.into_iter().collect(),
        ..healthy()
    }
}

fn closed(firewall: HostFirewall) -> FirewallFacts {
    FirewallFacts {
        firewall,
        port_open: Some(false),
        forward_open: Some(false),
    }
}

/// The finding whose summary contains `text`.
fn finding<'a>(findings: &'a [Finding], text: &str) -> &'a Finding {
    findings
        .iter()
        .find(|finding| finding.summary.contains(text))
        .unwrap_or_else(|| panic!("no finding says {text:?} in {findings:#?}"))
}

fn says(findings: &[Finding], text: &str) -> bool {
    findings
        .iter()
        .any(|finding| finding.summary.contains(text))
}

#[test]
fn a_server_that_works_has_nothing_worse_than_a_note() {
    let findings = examine(&healthy());

    assert_eq!(worst(&findings), Level::Note);
    assert_eq!(
        finding(&findings, "is running as quantunnel@vpn").level,
        Level::Good
    );
    assert!(says(
        &findings,
        "Datagrams arrive on UDP port 51820 (40 since the server started 1h 2m 5s ago)"
    ));
    assert!(says(&findings, "1 of 1 device is connected now."));
    assert!(says(&findings, "No firewall that setup knows"));
    assert!(says(&findings, "passed on to the internet"));

    // The address is the provider's, and that it passes UDP on is evident.
    let passed_on = finding(&findings, "That address is not on this machine");

    assert_eq!(passed_on.level, Level::Note);
    assert_eq!(passed_on.advice, ["It does pass UDP on: datagrams arrive."]);
}

#[test]
fn a_stopped_server_is_the_problem_and_nothing_is_guessed_about_traffic() {
    let findings = examine(&ServerFacts {
        service: Service::Stopped,
        report: None,
        forwarding: Some(false),
        translation: Some(false),
        ..healthy()
    });
    let stopped = finding(&findings, "The server is not running.");

    assert_eq!(stopped.level, Level::Problem);
    assert_eq!(
        stopped.advice[0],
        "sudo systemctl enable --now quantunnel@vpn"
    );
    assert!(stopped.advice[2].starts_with("sudo journalctl -u quantunnel@vpn"));
    // Forwarding is off because the server is; that is not a second problem.
    assert!(!says(&findings, "forwarding"));
    assert!(!says(&findings, "arrived"));
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.level == Level::Problem)
            .count(),
        1
    );
}

#[test]
fn a_server_that_will_not_survive_a_reboot_is_warned_about() {
    let findings = examine(&ServerFacts {
        service: Service::Running { enabled: false },
        ..healthy()
    });
    let finding = finding(&findings, "will not start after a reboot");

    assert_eq!(finding.level, Level::Warning);
    assert_eq!(finding.advice, ["sudo systemctl enable quantunnel@vpn"]);
}

#[test]
fn a_server_run_by_hand_is_named_by_its_file() {
    let by_hand = ServerFacts {
        reference: "/srv/vpn.toml".to_owned(),
        service: Service::NotAService,
        ..healthy()
    };

    assert!(says(&examine(&by_hand), "It is not run as a service"));

    let findings = examine(&ServerFacts {
        report: None,
        ..by_hand
    });

    assert_eq!(
        finding(&findings, "The server is not running.").advice,
        ["sudo quantunnel up /srv/vpn.toml"]
    );
}

#[test]
fn silence_behind_a_closed_firewall_is_a_problem_with_the_commands_that_open_it() {
    let findings = examine(&silent(Some(closed(HostFirewall::SavedIptables))));
    let nothing = finding(&findings, "Nothing has arrived on UDP port 51820");

    assert_eq!(nothing.level, Level::Warning);
    assert!(nothing.summary.contains("1h 2m 5s ago"));

    let firewall = finding(&findings, "has no rule that lets UDP port 51820 in");

    assert_eq!(firewall.level, Level::Problem);
    assert_eq!(
        firewall.advice,
        [
            "sudo iptables -I INPUT -p udp --dport 51820 -j ACCEPT",
            "sudo iptables -I FORWARD -i qtun0 -j ACCEPT",
            "sudo iptables -I FORWARD -o qtun0 -j ACCEPT",
            "sudo netfilter-persistent save",
            "Or have them run for you:",
            "sudo quantunnel server open-firewall vpn",
        ]
    );

    // The commands are given once, though passing on is closed too.
    let forward = finding(&findings, "lets traffic pass between qtun0");

    assert_eq!(forward.level, Level::Warning);
    assert!(forward.advice.is_empty());
    assert_eq!(worst(&findings), Level::Problem);
}

#[test]
fn silence_with_no_firewall_here_points_at_the_provider() {
    let findings = examine(&silent(None));
    let provider = finding(&findings, "That address is not on this machine");

    assert_eq!(provider.level, Level::Warning);
    assert!(provider.advice[0].contains("let UDP port 51820 through"));
    assert!(provider.advice[1].contains("security list"));
    assert!(provider.advice[2].contains("forward UDP port 51820"));
    // Nothing on this machine is called a problem.
    assert_eq!(worst(&findings), Level::Warning);
}

#[test]
fn what_arrives_is_not_called_blocked_whatever_the_rules_look_like() {
    // Rules of another shape let the port in; only passing on is closed.
    let findings = examine(&ServerFacts {
        firewalls: vec![closed(HostFirewall::Ufw)],
        ..healthy()
    });

    assert!(!says(&findings, "lets UDP port 51820 in"));

    let forward = finding(&findings, "lets traffic pass between qtun0");

    assert_eq!(forward.level, Level::Warning);
    assert!(forward.summary.contains("reach nothing beyond this server"));
    assert_eq!(forward.advice[0], "sudo ufw allow 51820/udp");
    assert_eq!(forward.advice[1], "sudo ufw route allow in on qtun0");
}

#[test]
fn an_open_firewall_is_said_to_be_open_and_one_that_cannot_be_asked_is_not_judged() {
    let open = FirewallFacts {
        firewall: HostFirewall::Firewalld,
        port_open: Some(true),
        forward_open: Some(true),
    };
    let findings = examine(&silent(Some(open)));

    assert_eq!(
        finding(&findings, "(firewalld) lets the server's traffic through").level,
        Level::Good
    );

    let unknown = FirewallFacts {
        port_open: None,
        forward_open: None,
        ..open
    };
    let findings = examine(&silent(Some(unknown)));
    let asked = finding(&findings, "could not be asked");

    assert_eq!(asked.level, Level::Note);
    assert_eq!(
        asked.advice[0],
        "sudo firewall-cmd --permanent --add-port=51820/udp"
    );

    // Without translation, passing on is nobody's concern.
    let findings = examine(&ServerFacts {
        nat: false,
        firewalls: vec![FirewallFacts {
            forward_open: Some(false),
            ..open
        }],
        ..healthy()
    });

    assert!(says(
        &findings,
        "(firewalld) lets the server's traffic through"
    ));
    assert!(says(&findings, "does not pass traffic on to the internet"));
}

#[test]
fn without_privileges_the_firewall_is_not_judged_and_sudo_is_suggested() {
    let findings = examine(&ServerFacts {
        privileged: false,
        firewalls: Vec::new(),
        translation: None,
        ..healthy()
    });
    let finding = finding(&findings, "was not looked at");

    assert_eq!(finding.level, Level::Note);
    assert_eq!(finding.advice, ["sudo quantunnel server doctor vpn"]);
    assert!(!says(&findings, "No firewall"));
}

#[test]
fn datagrams_from_nobody_the_server_admits_are_told_apart_from_silence() {
    let findings = examine(&ServerFacts {
        report: Some(report(12, &[false])),
        ..healthy()
    });
    let strangers = finding(&findings, "no device has completed a connection");

    assert_eq!(strangers.level, Level::Warning);
    assert_eq!(strangers.advice[1], "sudo quantunnel invite vpn <device>");
    assert!(says(&findings, "the way in is open"));
}

#[test]
fn a_server_older_than_the_counter_is_judged_by_what_its_devices_received() {
    let mut old = report(0, &[true]);

    old.peers[0].traffic.packets_received = 7;

    let findings = examine(&ServerFacts {
        report: Some(old),
        ..healthy()
    });

    assert!(says(
        &findings,
        "Datagrams arrive on UDP port 51820 (7 since"
    ));
}

#[test]
fn a_new_server_is_told_how_to_invite_and_silence_is_only_a_note() {
    let findings = examine(&ServerFacts {
        devices: 0,
        report: Some(report(0, &[])),
        ..healthy()
    });
    let invite = finding(&findings, "No device has been invited yet.");

    assert_eq!(
        invite.advice,
        ["sudo quantunnel invite vpn laptop --full-tunnel --dns 9.9.9.9 --kill-switch"]
    );
    assert_eq!(finding(&findings, "Nothing has arrived").level, Level::Note);
}

#[test]
fn where_devices_are_told_to_look_is_judged() {
    let with = |endpoint: Option<EndpointFacts>| {
        examine(&ServerFacts {
            endpoint,
            ..healthy()
        })
    };

    assert_eq!(
        finding(
            &with(Some(endpoint("45.76.10.20:51820", true))),
            "this machine's own address"
        )
        .level,
        Level::Good
    );

    let private = with(Some(endpoint("10.0.0.5:51820", true)));

    assert_eq!(finding(&private, "a private address").level, Level::Warning);

    let other_port = with(Some(endpoint("45.76.10.20:4000", false)));

    assert!(says(
        &other_port,
        "Devices are told port 4000, and the server listens on 51820"
    ));

    let named = with(Some(EndpointFacts {
        configured: "vpn.example.com:51820".parse().unwrap(),
        address: Ok("45.76.10.20".parse::<IpAddr>().unwrap()),
        local: false,
    }));

    assert!(says(
        &named,
        "at vpn.example.com:51820, which is 45.76.10.20."
    ));

    let lost = with(Some(EndpointFacts {
        configured: "vpn.example.com:51820".parse().unwrap(),
        address: Err("no such name".to_owned()),
        local: false,
    }));
    let missing = finding(&lost, "that name cannot be found: no such name");

    assert_eq!(missing.level, Level::Problem);

    let unsaid = with(None);

    assert_eq!(
        finding(&unsaid, "does not say where devices reach").level,
        Level::Note
    );
}

#[test]
fn a_server_with_ipv6_is_judged_on_passing_ipv6_on_as_well() {
    let working = Ipv6Facts {
        forwarding: Some(true),
        translation: Some(true),
        public: true,
    };
    let with = |ipv6: Ipv6Facts| {
        examine(&ServerFacts {
            ipv6: Some(ipv6),
            ..healthy()
        })
    };

    // A server without an IPv6 address is not asked about any of it.
    assert!(!says(&examine(&healthy()), "IPv6"));

    let good = with(working);

    assert_eq!(
        finding(&good, "IPv6 traffic is passed on too").level,
        Level::Good
    );
    assert_eq!(worst(&good), Level::Note);

    let off = with(Ipv6Facts {
        forwarding: Some(false),
        ..working
    });
    let forwarding = finding(&off, "IPv6 forwarding is off");

    assert_eq!(forwarding.level, Level::Problem);
    assert_eq!(forwarding.advice, ["sudo systemctl restart quantunnel@vpn"]);
    // IPv4 is judged on its own.
    assert!(says(&off, "passed on to the internet under"));

    let both = with(Ipv6Facts {
        forwarding: Some(false),
        translation: Some(false),
        ..working
    });
    assert!(says(&both, "IPv6 forwarding is off"));
    assert!(says(&both, "IPv6 address translation is gone"));

    let gone = with(Ipv6Facts {
        translation: Some(false),
        ..working
    });

    assert_eq!(
        finding(&gone, "IPv6 address translation is gone").level,
        Level::Problem
    );

    // A machine without IPv6 of its own is worth knowing, not wrong.
    let nowhere = with(Ipv6Facts {
        public: false,
        ..working
    });

    assert_eq!(
        finding(&nowhere, "no IPv6 to the internet").level,
        Level::Note
    );
    assert_eq!(worst(&nowhere), Level::Note);

    // What could not be asked is not judged.
    let unknown = with(Ipv6Facts {
        translation: None,
        ..working
    });

    assert!(!says(&unknown, "IPv6"));

    // A stopped server has turned all of it off itself.
    let stopped = examine(&ServerFacts {
        service: Service::Stopped,
        report: None,
        ipv6: Some(Ipv6Facts {
            forwarding: Some(false),
            translation: Some(false),
            public: true,
        }),
        ..healthy()
    });

    assert!(!says(&stopped, "IPv6"));
}

#[test]
fn forwarding_or_translation_lost_while_running_is_a_problem() {
    let off = examine(&ServerFacts {
        forwarding: Some(false),
        ..healthy()
    });
    let forwarding = finding(&off, "IPv4 forwarding is off");

    assert_eq!(forwarding.level, Level::Problem);
    assert_eq!(forwarding.advice, ["sudo systemctl restart quantunnel@vpn"]);

    let gone = examine(&ServerFacts {
        translation: Some(false),
        ..healthy()
    });

    assert_eq!(
        finding(&gone, "address translation is gone").level,
        Level::Problem
    );

    // What could not be asked is not judged.
    let unknown = examine(&ServerFacts {
        translation: None,
        ..healthy()
    });

    assert!(!says(&unknown, "translation"));
    assert!(!says(&unknown, "passed on to the internet under"));
}

#[test]
fn a_finding_prints_its_level_and_indents_its_advice() {
    let findings = examine(&ServerFacts {
        service: Service::Running { enabled: false },
        ..healthy()
    });

    assert_eq!(
        finding(&findings, "reboot").to_string(),
        "warning  The server is running as quantunnel@vpn, but will not start after a reboot.\n         \
         sudo systemctl enable quantunnel@vpn"
    );
    assert!(
        findings[1]
            .to_string()
            .starts_with("ok       Datagrams arrive")
    );
}

#[test]
fn ufw_status_is_read_for_the_port_and_for_passing_traffic_on() {
    // As `ufw status` prints after the commands setup suggests.
    let open = "\
Status: active

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
51820/udp                  ALLOW       Anywhere
22/tcp (v6)                ALLOW       Anywhere (v6)
51820/udp (v6)             ALLOW       Anywhere (v6)

Anywhere                   ALLOW FWD   Anywhere on qtun0
Anywhere on qtun0          ALLOW FWD   Anywhere
Anywhere (v6)              ALLOW FWD   Anywhere (v6) on qtun0
Anywhere (v6) on qtun0     ALLOW FWD   Anywhere (v6)
";

    assert_eq!(read_ufw_status(open, 51820, "qtun0"), (true, true));
    // Another port, another interface.
    assert_eq!(read_ufw_status(open, 51821, "qtun0"), (false, true));
    assert_eq!(read_ufw_status(open, 51820, "qtun1"), (true, false));
    assert_eq!(read_ufw_status(open, 51820, "qtun"), (true, false));

    let partly = "\
Status: active

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
51820/tcp                  ALLOW       Anywhere
51820/udp                  ALLOW       192.168.1.0/24
51820/udp                  DENY        Anywhere
Anywhere                   ALLOW FWD   Anywhere on qtun0
";

    // The wrong protocol, one network only, a refusal, and one direction.
    assert_eq!(read_ufw_status(partly, 51820, "qtun0"), (false, false));
    // A port allowed for both protocols is written without one.
    assert_eq!(
        read_ufw_status(
            "51820                      ALLOW       Anywhere\n",
            51820,
            "qtun0"
        ),
        (true, false)
    );
    assert_eq!(
        read_ufw_status("Status: inactive\n", 51820, "qtun0"),
        (false, false)
    );
}

#[test]
fn doctor_rejects_non_public_ipv6_and_keeps_findings_independent() {
    let private = examine(&ServerFacts {
        endpoint: Some(endpoint("[2001:db8::1]:51820", false)),
        forwarding: Some(false),
        translation: Some(false),
        ..healthy()
    });
    assert!(says(&private, "a private address"));
    assert!(says(&private, "IPv4 forwarding is off"));
    assert!(says(&private, "address translation is gone"));
}

#[test]
fn ufw_parser_ignores_comments_and_restricted_forward_rules() {
    let status = "51820/udp ALLOW Anywhere # documented\n                  Anywhere on qtun0 ALLOW FWD 192.168.1.0/24\n                  Anywhere ALLOW FWD Anywhere on qtun0\n";
    assert_eq!(read_ufw_status(status, 51820, "qtun0"), (true, false));
}

#[test]
fn doctor_quotes_path_references() {
    let findings = examine(&ServerFacts {
        reference: "/srv/my vpn.toml".to_owned(),
        service: Service::NotAService,
        report: None,
        ..healthy()
    });
    assert!(
        finding(&findings, "The server is not running")
            .advice
            .iter()
            .any(|line| line == "sudo quantunnel up '/srv/my vpn.toml'")
    );
}
