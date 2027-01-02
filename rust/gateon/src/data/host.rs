// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The machine the gateway runs on, and what the process takes of it.

use std::path::Path;
use std::time::{Duration, Instant};

use nix::ifaddrs::getifaddrs;
use nix::net::if_::InterfaceFlags;
use nix::sys::statvfs::statvfs;

/// How long a reading of the processors is the newest: over less, the ticks
/// they are counted in say nothing.
const FRESH: Duration = Duration::from_secs(1);

/// How much of the machine is in use. What cannot be read is 0.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Usage {
    /// Of all processors, in percent.
    pub cpu_percent: f64,
    /// Of the memory, in percent.
    pub memory_percent: f64,
    /// The machine's memory, in bytes.
    pub memory_total: u64,
    /// This process's memory, in bytes.
    pub resident: u64,
    /// This process's threads.
    pub threads: u64,
    /// The disk the data is on, in bytes.
    pub disk_total: u64,
    /// How much of it is taken.
    pub disk_used: u64,
}

/// Reads the usage; processors are measured since the reading before.
#[derive(Debug, Default)]
pub struct Meter {
    last: Option<(Instant, f64)>,
    ticks: (u64, u64),
}

fn text(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// A line such as `MemTotal:   123 kB`, in its unit.
fn field(text: &str, name: &str) -> u64 {
    let line = text.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(':'));
    line.and_then(|rest| rest.split_whitespace().next()?.parse().ok()).unwrap_or(0)
}

/// All ticks, and the idle ones of them.
fn ticks(stat: &str) -> (u64, u64) {
    let all: Vec<u64> =
        stat.lines().next().unwrap_or_default().split_whitespace().skip(1).filter_map(|t| t.parse().ok()).collect();
    // What guests take is in the first two already.
    let total = all.iter().take(8).sum();
    (total, all.iter().skip(3).take(2).sum())
}

#[expect(clippy::cast_precision_loss, reason = "a percentage needs no more")]
fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 { 0.0 } else { part as f64 * 100.0 / whole as f64 }
}

impl Meter {
    fn cpu(&mut self) -> f64 {
        if let Some((_, percent)) = self.last.filter(|(at, _)| at.elapsed() < FRESH) {
            return percent;
        }
        let (now, before) = (ticks(&text("/proc/stat")), self.ticks);
        let (total, idle) = (now.0.saturating_sub(before.0), now.1.saturating_sub(before.1));
        let busy = percent(total.saturating_sub(idle), total);
        self.ticks = now;
        self.last = Some((Instant::now(), busy));
        busy
    }

    /// Reads it all. `data` is on the disk that is asked about.
    pub fn read(&mut self, data: &Path) -> Usage {
        let (memory, own) = (text("/proc/meminfo"), text("/proc/self/status"));
        let memory_total = field(&memory, "MemTotal");
        let disk = statvfs(data).map(|d| {
            let unit = d.fragment_size();
            (wide(d.blocks()).saturating_mul(unit), wide(d.blocks_free()).saturating_mul(unit))
        });
        let (disk_total, disk_free) = disk.unwrap_or_default();
        Usage {
            cpu_percent: self.cpu(),
            memory_percent: percent(memory_total.saturating_sub(field(&memory, "MemAvailable")), memory_total),
            memory_total: memory_total * 1024,
            resident: field(&own, "VmRSS") * 1024,
            threads: field(&own, "Threads"),
            disk_total,
            disk_used: disk_total.saturating_sub(disk_free),
        }
    }
}

/// A network interface.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Interface {
    /// Its name.
    pub name: String,
    /// Its hardware address, if it has one.
    pub mac: String,
    /// Whether it is switched on.
    pub is_up: bool,
    /// Whether it has a link.
    pub is_running: bool,
    /// Whether it only leads back here.
    pub is_loopback: bool,
    /// Its addresses.
    pub addresses: Vec<std::net::IpAddr>,
}

/// The machine's network interfaces.
pub fn interfaces() -> Vec<Interface> {
    let mut found: Vec<Interface> = Vec::new();
    for entry in getifaddrs().into_iter().flatten() {
        let at = found.iter().position(|i| i.name == entry.interface_name).unwrap_or(found.len());
        if at == found.len() {
            found.push(Interface {
                name: entry.interface_name.clone(),
                is_up: entry.flags.contains(InterfaceFlags::IFF_UP),
                is_running: entry.flags.contains(InterfaceFlags::IFF_RUNNING),
                is_loopback: entry.flags.contains(InterfaceFlags::IFF_LOOPBACK),
                ..Interface::default()
            });
        }
        let (Some(this), Some(address)) = (found.get_mut(at), entry.address) else { continue };
        if let Some(v4) = address.as_sockaddr_in() {
            this.addresses.push(v4.ip().into());
        } else if let Some(v6) = address.as_sockaddr_in6() {
            this.addresses.push(v6.ip().into());
        } else if let Some(mac) = address.as_link_addr().and_then(|l| l.addr()).filter(|mac| *mac != [0; 6]) {
            this.mac = mac.map(|b| format!("{b:02x}")).join(":");
        }
    }
    found
}

/// How large the disk is that `path` is on, and how much of it is free for
/// this gateway.
pub fn room(path: &Path) -> Option<(u64, u64)> {
    let disk = statvfs(path).ok()?;
    let unit = disk.fragment_size();
    Some((wide(disk.blocks()).saturating_mul(unit), wide(disk.blocks_available()).saturating_mul(unit)))
}

/// What the machine is called.
pub fn name() -> String {
    nix::unistd::gethostname().ok().and_then(|name| name.into_string().ok()).unwrap_or_default()
}

/// The interface the default route is on: the one with the lowest metric.
pub fn default_interface() -> Option<String> {
    routed(&text("/proc/net/route"))
}

fn routed(table: &str) -> Option<String> {
    let routes = table.lines().skip(1).filter_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [name, to, _, _, _, _, metric, mask, ..] = fields.as_slice() else { return None };
        (*to == "00000000" && *mask == "00000000").then(|| Some((metric.parse::<u64>().ok()?, (*name).to_owned())))?
    });
    routes.min().map(|(_, name)| name)
}

/// A count of blocks, which not every system keeps in as many bits.
fn wide(count: impl Into<u64>) -> u64 {
    count.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_machine_is_read_from_what_it_says() {
        assert_eq!(ticks("cpu  10 1 5 80 4 0 0 0 7 0\ncpu0 1 1 1 1"), (100, 84));
        assert_eq!(ticks(""), (0, 0));
        assert_eq!(field("MemTotal:  16 kB\nMemFree: 1 kB", "MemTotal"), 16);
        assert_eq!(field("MemTotalX:  16 kB", "MemTotal"), 0);
        let table = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU\n\
                     eth0 0000FEA9 0 1 0 0 0 0000FFFF 0\n\
                     wlan0 00000000 0102A8C0 3 0 0 600 00000000 0\n\
                     eth1 00000000 0102A8C0 3 0 0 100 00000000 0\n";
        assert_eq!(routed(table).as_deref(), Some("eth1"));
        assert_eq!(routed("Iface\neth0 00000000"), None);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn this_machine_has_all_of_it() {
        let usage = Meter::default().read(Path::new("."));
        assert!(usage.memory_total > usage.resident && usage.resident > 0 && usage.threads > 0, "{usage:?}");
        assert!(usage.disk_total >= usage.disk_used && usage.disk_total > 0, "{usage:?}");
        assert!((0.0..=100.0).contains(&usage.cpu_percent) && (0.0..=100.0).contains(&usage.memory_percent), "{usage:?}");
        assert!(interfaces().iter().any(|i| i.is_loopback && i.is_up && !i.addresses.is_empty()), "{:?}", interfaces());
    }
}
