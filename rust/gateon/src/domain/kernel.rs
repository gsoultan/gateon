// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the settings ask of the filter inside the kernel, and what to tell an
//! operator whose machine cannot run it.

use std::collections::BTreeSet;

use beerus::Result;
use gateon_proto::v1::EbpfConfig;

use super::fail::invalid;
use super::network::Network;

/// The steps of the longest knock, as the filter has room for.
pub const STEPS: usize = 8;
/// The networks that the filter has room for, of each family.
pub const NETWORKS: usize = 1_024;
/// The longest name that Linux gives an interface.
const LONGEST_NAME: usize = 15;

/// Why a packet was dropped, in the order in which the filter counts, and as
/// the metrics call it.
pub const REASONS: [&str; 5] = ["shunned_ip", "invalid_port_knock", "rate_limited", "syn_flood", "ip_options_syn"];

/// Who may come to the port of the dashboard.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Gate {
    /// The port, or 0 when it is open to all.
    pub port: u16,
    /// The ports to knock at, in turn; none when knocking opens nothing.
    pub knock: Vec<u16>,
    /// Who may come without knocking.
    pub listed: Vec<Network>,
}

/// What the filter is asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    /// The interface, or nothing for the one that the default route is on.
    pub interface: Option<String>,
    /// Whether the network driver is asked first.
    pub is_early: bool,
    /// Whether the slow way is taken where the driver cannot run it.
    pub is_generic_allowed: bool,
    /// Whether blocked addresses are dropped.
    pub is_blocking: bool,
    /// Whether everybody is held to a number of packets.
    pub is_limiting: bool,
    /// Who may come to the port of the dashboard.
    pub gate: Gate,
    /// What is asked for and is not done, for the operator.
    pub gaps: Vec<&'static str>,
}

fn port(number: i32) -> Option<u16> {
    u16::try_from(number).ok().filter(|port| *port != 0)
}

/// The networks that are named, without what is none.
fn networks(named: &[String]) -> Vec<Network> {
    named.iter().filter_map(|text| Network::parse(text)).take(NETWORKS).collect()
}

/// The port that the settings keep for the few, which is the one the dashboard
/// is at unless they name another.
fn kept_port(config: &EbpfConfig, dashboard: u16) -> u16 {
    port(config.mgmt_port).unwrap_or(dashboard)
}

/// Who may come to the dashboard, and what of it cannot be done: `is_served`
/// says where the gateway listens.
fn gate(config: &EbpfConfig, dashboard: u16, is_served: impl Fn(u16) -> bool, gaps: &mut Vec<&'static str>) -> Gate {
    let listed = if config.enable_mgmt_whitelist { networks(&config.mgmt_whitelist_ips) } else { Vec::new() };
    let mut knock: Vec<u16> = Vec::new();
    if config.enable_knocking {
        knock.extend(config.knocking_sequence.iter().filter_map(|number| port(*number)).take(STEPS));
        if knock.is_empty() {
            gaps.push("no ports are named to knock at, so knocking hides nothing");
        } else if knock.iter().any(|port| is_served(*port)) {
            knock.clear();
            gaps.push("the gateway itself listens at one of the ports to knock at, so knocking hides nothing");
        }
    }
    if config.enable_mgmt_whitelist && listed.is_empty() {
        gaps.push("nobody is on the list for the management port, so the list shuts out nobody");
    }
    let is_kept = !knock.is_empty() || !listed.is_empty();
    Gate { port: if is_kept { kept_port(config, dashboard) } else { 0 }, knock, listed }
}

/// What the settings ask for, if it is anything. `dashboard` is the port of
/// the management API.
pub fn order(config: &EbpfConfig, dashboard: u16, is_served: impl Fn(u16) -> bool) -> Option<Order> {
    let mut gaps = Vec::new();
    let gate = gate(config, dashboard, is_served, &mut gaps);
    if config.xdp_load_balancing {
        gaps.push("XDP load balancing is not available, and the gateway balances the load itself");
    }
    let is_early = config.xdp_rate_limit || config.xdp_ip_shunning || gate.port != 0;
    (config.enabled && (is_early || config.tc_filtering)).then(|| Order {
        interface: Some(config.interface.trim().to_owned()).filter(|name| !name.is_empty()),
        is_early,
        is_generic_allowed: config.allow_generic_xdp,
        is_blocking: config.xdp_ip_shunning || config.tc_filtering,
        is_limiting: config.xdp_rate_limit,
        gate,
        gaps,
    })
}

/// Refuses settings that could not be carried out, or that would shut out
/// everybody.
///
/// # Errors
/// Which one, and why.
pub fn check(config: &EbpfConfig) -> Result<()> {
    let name = config.interface.trim();
    if name.len() > LONGEST_NAME || name.contains(|c: char| c == '/' || c.is_whitespace()) || [".", ".."].contains(&name) {
        return Err(invalid(format!("ebpf.interface {name:?} is not the name of a network interface")));
    }
    if config.mgmt_port != 0 && port(config.mgmt_port).is_none() {
        return Err(invalid(format!("ebpf.mgmt_port {} is not a port", config.mgmt_port)));
    }
    if let Some(named) = config.mgmt_whitelist_ips.iter().find(|text| Network::parse(text).is_none()) {
        return Err(invalid(format!("ebpf.mgmt_whitelist_ips: {named:?} is neither an address nor a network")));
    }
    if config.mgmt_whitelist_ips.len() > NETWORKS {
        return Err(invalid(format!("ebpf.mgmt_whitelist_ips: there is room for {NETWORKS}")));
    }
    if !config.enable_knocking {
        return Ok(());
    }
    let refused = |why: &str| Err(invalid(format!("ebpf.knocking_sequence {why}")));
    let sequence = &config.knocking_sequence;
    if sequence.is_empty() || sequence.len() > STEPS {
        return refused("has to have one to eight ports: without them nobody could open the management port");
    }
    if sequence.iter().any(|number| port(*number).is_none()) {
        return refused("has a number in it that is not a port");
    }
    if sequence.iter().collect::<BTreeSet<_>>().len() != sequence.len() {
        return refused("has the same port in it twice");
    }
    if config.mgmt_port != 0 && sequence.contains(&config.mgmt_port) {
        return refused("has the management port in it, which is what it opens");
    }
    Ok(())
}

/// What the gateway lacks to put a program into the kernel, of the rights in
/// `status`, which is a `/proc/<pid>/status`. Nothing when that cannot be
/// read: the kernel has the last word.
pub fn missing_rights(status: &str) -> Vec<&'static str> {
    let held = status.lines().find_map(|line| line.strip_prefix("CapEff:"));
    let Some(held) = held.and_then(|held| u64::from_str_radix(held.trim(), 16).ok()) else { return Vec::new() };
    let has = |right: u32| held >> right & 1 == 1;
    // The right to administer the system has both in it.
    let (network, all, programs) = (has(12), has(21), has(39));
    let wanted = [(programs, "CAP_BPF"), (network, "CAP_NET_ADMIN")];
    wanted.into_iter().filter(|(is_held, _)| !is_held && !all).map(|(_, name)| name).collect()
}

/// What is known of a network card. What is not known is 0 or empty.
#[derive(Clone, Debug, Default)]
pub struct Card {
    /// Its name.
    pub name: String,
    /// The driver, such as `ena`.
    pub driver: String,
    /// The longest packet it sends, in bytes.
    pub mtu: usize,
    /// The queues it receives with.
    pub queues: usize,
    /// The processors of the machine.
    pub processors: usize,
    /// The bytes of a page of memory.
    pub page: usize,
}

impl Card {
    /// The longest packet with which most drivers run the filter: one page has
    /// to hold it with the room before and after it that the kernel wants.
    fn longest(&self) -> usize {
        const ETHERNET: usize = 14 + 4 + 4;
        const BEFORE: usize = 256;
        const AFTER: usize = 320;
        self.page.saturating_sub(ETHERNET + BEFORE + AFTER)
    }

    /// Why its driver does not run the filter, and what can be done: one
    /// sentence each, without what would be a guess. `said` is the kernel's word.
    pub fn refusal(&self, said: &str) -> String {
        let (name, longest) = (&self.name, self.longest());
        let mut why = Vec::new();
        if self.mtu > longest && longest > 0 {
            why.push(format!(
                "Its MTU of {} is more than the {longest} bytes that fit a page; `ip link set dev {name} mtu {longest}` changes that.",
                self.mtu
            ));
        }
        if self.queues > 1 && self.queues >= self.processors && self.processors > 0 {
            why.push(format!(
                "It may use all its queues, and some drivers need half of them for this; `ethtool -l {name}` shows them and \
                 `ethtool -L {name} combined {}` changes that.",
                self.queues / 2
            ));
        }
        let driver = if self.driver.is_empty() { String::new() } else { format!(" ({})", self.driver) };
        let why = if why.is_empty() { String::new() } else { format!(" {}", why.join(" ")) };
        format!("the driver of {name}{driver} does not run it: {said}.{why}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(change: impl FnOnce(&mut EbpfConfig)) -> EbpfConfig {
        let mut config = EbpfConfig { enabled: true, ..EbpfConfig::default() };
        change(&mut config);
        config
    }

    fn ordered(change: impl FnOnce(&mut EbpfConfig)) -> Option<Order> {
        order(&config(change), 8080, |port| port == 443)
    }

    #[test]
    fn each_setting_asks_for_what_it_says() {
        assert_eq!(ordered(|_| {}), None);
        assert_eq!(ordered(|c| (c.enabled, c.xdp_ip_shunning) = (false, true)), None);
        let facts = |order: Option<Order>| order.map(|o| (o.is_early, o.is_blocking, o.is_limiting, o.gate.port));
        assert_eq!(facts(ordered(|c| c.xdp_ip_shunning = true)), Some((true, true, false, 0)));
        assert_eq!(facts(ordered(|c| c.xdp_rate_limit = true)), Some((true, false, true, 0)));
        assert_eq!(facts(ordered(|c| c.tc_filtering = true)), Some((false, true, false, 0)));
        let listed = |c: &mut EbpfConfig| (c.enable_mgmt_whitelist, c.mgmt_whitelist_ips) = (true, vec!["10.0.0.0/8".into()]);
        assert_eq!(facts(ordered(listed)), Some((true, false, false, 8080)));
        let knock = |c: &mut EbpfConfig| (c.enable_knocking, c.knocking_sequence, c.mgmt_port) = (true, vec![7000, 8000], 9000);
        let gate = ordered(knock).map(|o| o.gate);
        assert_eq!(gate, Some(Gate { port: 9000, knock: vec![7000, 8000], listed: Vec::new() }));
        let named = ordered(|c| (c.tc_filtering, c.interface) = (true, " eth1 ".into()));
        assert_eq!(named.and_then(|o| o.interface).as_deref(), Some("eth1"));
    }

    #[test]
    fn nobody_is_shut_out_by_a_list_or_a_knock_that_cannot_be() {
        let gaps = |change: fn(&mut EbpfConfig)| {
            let order = ordered(|c| {
                c.tc_filtering = true;
                change(c);
            });
            order.map(|o| (o.gate, o.gaps.len()))
        };
        let open = |count| Some((Gate::default(), count));
        assert_eq!(gaps(|_| {}), open(0));
        assert_eq!(gaps(|c| c.enable_mgmt_whitelist = true), open(1));
        assert_eq!(gaps(|c| c.enable_knocking = true), open(1));
        // Whoever came to that entrypoint would be dropped as if they knocked.
        assert_eq!(gaps(|c| (c.enable_knocking, c.knocking_sequence) = (true, vec![7000, 443])), open(1));
        assert_eq!(gaps(|c| c.xdp_load_balancing = true), open(1));
        // What is listed counts only where the list does.
        assert_eq!(gaps(|c| c.mgmt_whitelist_ips = vec!["10.0.0.1".into()]), open(0));
    }

    #[test]
    fn settings_that_cannot_be_are_refused() {
        for (is_good, change) in [
            (true, (|_| {}) as fn(&mut EbpfConfig)),
            (true, |c| c.interface = "enp0s31f6".into()),
            (false, |c| c.interface = "../eth0".into()),
            (false, |c| c.interface = "..".into()),
            (false, |c| c.interface = "sixteen-letters-".into()),
            (false, |c| c.mgmt_port = 65_536),
            (false, |c| c.mgmt_port = -1),
            (true, |c| c.mgmt_whitelist_ips = vec!["203.0.113.7".into(), "2001:db8::/32".into()]),
            (false, |c| c.mgmt_whitelist_ips = vec!["office".into()]),
            (false, |c| c.mgmt_whitelist_ips = vec!["10.0.0.1".into(); NETWORKS + 1]),
            (false, |c| c.enable_knocking = true),
            (true, |c| (c.enable_knocking, c.knocking_sequence) = (true, vec![7000])),
            (true, |c| (c.enable_knocking, c.knocking_sequence) = (true, (7000..7008).collect())),
            (false, |c| (c.enable_knocking, c.knocking_sequence) = (true, (7000..7009).collect())),
            (false, |c| (c.enable_knocking, c.knocking_sequence) = (true, vec![7000, 0])),
            (false, |c| (c.enable_knocking, c.knocking_sequence) = (true, vec![7000, 8000, 7000])),
            (false, |c| (c.enable_knocking, c.knocking_sequence, c.mgmt_port) = (true, vec![7000, 9000], 9000)),
            // Nobody knocks, so it does not matter.
            (true, |c| c.knocking_sequence = vec![0, 0]),
        ] {
            let config = config(change);
            assert_eq!(check(&config).is_ok(), is_good, "{config:?}");
        }
    }

    #[test]
    fn the_rights_are_named_that_are_missing() {
        let missing = |held: u64| missing_rights(&format!("Name:\tgateon\nCapEff:\t{held:016x}\n"));
        assert_eq!(missing(0), ["CAP_BPF", "CAP_NET_ADMIN"]);
        assert_eq!(missing(1 << 12), ["CAP_BPF"]);
        assert_eq!(missing(1 << 39), ["CAP_NET_ADMIN"]);
        assert!(missing(1 << 39 | 1 << 12).is_empty() && missing(1 << 21).is_empty());
        assert!(missing_rights("").is_empty());
    }

    #[test]
    fn it_is_said_why_a_driver_refuses() {
        let card = Card { name: "ens5".into(), driver: "ena".into(), mtu: 9001, queues: 2, processors: 2, page: 4096 };
        let told = card.refusal("Invalid argument");
        assert!(told.contains("ens5 (ena)") && told.contains("mtu 3498") && told.contains("combined 1"), "{told}");
        let card = Card { name: "eth0".into(), ..Card::default() };
        assert_eq!(card.refusal("Not supported"), "the driver of eth0 does not run it: Not supported.");
        let card = Card { mtu: 1500, page: 4096, queues: 1, processors: 4, name: "eth0".into(), ..Card::default() };
        assert_eq!(card.refusal("Not supported"), "the driver of eth0 does not run it: Not supported.");
    }
}
