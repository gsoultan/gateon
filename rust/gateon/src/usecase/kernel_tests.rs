// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The filter in the kernel, as the settings and the blocks ask for it. Those
//! tests that attach it are run by `scripts/kernel-check.sh`, which makes a
//! network card that leads to another host, `gk-peer`.

use std::io::Read;
use std::net::TcpListener;
use std::process::{Command, Stdio};

use gateon_proto::v1::{self, EbpfConfig};

use super::Control;
use super::object_tests::{entrypoint, started, started_in};
use super::settings_tests::note;
use crate::domain::network::Network;
use crate::scratch::Dir;

type Outcome<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The card, its address, and the address of the other host.
const CARD: &str = "gk0";
const HERE: &str = "10.77.0.1";
const PEER: &str = "10.77.0.2";

fn ask(control: &Control, change: impl FnOnce(&mut EbpfConfig)) -> Outcome<Vec<String>> {
    let mut config = (*control.config()).clone();
    let mut ebpf = EbpfConfig { enabled: true, interface: CARD.into(), ..EbpfConfig::default() };
    change(&mut ebpf);
    config.ebpf = Some(ebpf);
    control.save_settings(config, true, note())?;
    Ok(tend(control))
}

fn tend(control: &Control) -> Vec<String> {
    control.tend_kernel().into_iter().map(|told| told.what).collect()
}

fn block(control: &Control, source: &str) -> Outcome {
    let asked = v1::MitigateThreatRequest { source: source.into(), ..Default::default() };
    if control.block(&asked)?.success { Ok(()) } else { Err("it was not blocked".into()) }
}

fn run(line: &str) -> Outcome<bool> {
    Ok(Command::new("sh").args(["-c", line]).stdout(Stdio::null()).status()?.success())
}

/// Whether the other host reaches a port here.
fn reaches(listener: &TcpListener) -> Outcome<bool> {
    let port = listener.local_addr()?.port();
    run(&format!("ip netns exec gk-peer timeout 1 bash -c 'exec 3<>/dev/tcp/{HERE}/{port}' 2>/dev/null"))
}

/// Where it is attached, and how.
fn place(control: &Control) -> Option<(String, &'static str)> {
    control.filtering().place.map(|place| (place.interface, place.mode))
}

#[test]
fn nothing_is_attached_that_nobody_asked_for() -> Outcome {
    let dir = Dir::new()?;
    let control = started(&dir)?;
    assert_eq!(tend(&control), Vec::<String>::new());
    let of = control.filtering();
    assert!(!of.is_wanted && of.place.is_none() && of.why.is_none() && of.drops.is_empty() && of.blocked == 0);
    Ok(())
}

#[test]
fn why_it_is_not_attached_is_said_once() -> Outcome {
    let dir = Dir::new()?;
    let control = started(&dir)?;
    let told = ask(&control, |c| (c.interface, c.xdp_ip_shunning) = ("no-such-card".into(), true))?;
    assert_eq!(told.len(), 1, "{told:?}");
    let of = control.filtering();
    assert!(of.is_wanted && of.place.is_none() && of.why.is_some_and(|why| told.iter().all(|told| told.contains(&why))));
    assert_eq!(tend(&control), Vec::<String>::new());
    Ok(())
}

#[test]
fn it_is_told_where_the_gateway_listens_and_whom_to_spare() -> Outcome {
    let dir = Dir::new()?;
    let network = |text| Network::parse(text).into_iter().collect();
    let control = started_in(&dir, |env| {
        (env.never_blocked, env.trusted_proxies) = (network("198.51.100.9"), network("10.0.0.0/8"));
        (env.management.port, env.traffic.packets) = (Some(9090), 700);
    })?;
    control.save_object(entrypoint("web", ":8443"), true)?;
    let _ = ask(&control, |c| (c.interface, c.tc_filtering) = ("no-such-card".into(), true))?;
    let (_, rules) = control.kernel_order().ok_or("nothing is asked for")?;
    assert!(rules.served.iter().eq(&[8443, 9090]) && rules.packets == 0 && rules.port == 0, "{rules:?}");
    let spared = [("10.0.0.0".parse()?, 8), ("198.51.100.9".parse()?, 32)];
    assert!(rules.spared.iter().eq(&spared), "{rules:?}");

    let mut config = (*control.config()).clone();
    config.waf.get_or_insert_default().trust_cloudflare_headers = true;
    control.save_settings(config, true, note())?;
    let _ = ask(&control, |c| {
        (c.interface, c.xdp_rate_limit) = ("no-such-card".into(), true);
        (c.enable_knocking, c.knocking_sequence) = (true, vec![7001]);
    })?;
    let (_, rules) = control.kernel_order().ok_or("nothing is asked for")?;
    assert_eq!((rules.packets, rules.port, &rules.knock), (700, 9090, &vec![7001]));
    assert!(rules.spared.contains(&("173.245.48.0".parse()?, 20)) && rules.spared.len() > 10);
    Ok(())
}

#[test]
#[ignore = "needs the rights of the kernel: scripts/kernel-check.sh"]
fn a_block_and_a_setting_are_in_force_at_once() -> Outcome {
    let dir = Dir::new()?;
    let control = started(&dir)?;
    let listener = TcpListener::bind((HERE, 0))?;
    assert!(reaches(&listener)?);
    let told = ask(&control, |c| c.xdp_ip_shunning = true)?;
    assert_eq!(told, [format!("the filter in the kernel is attached to {CARD} (native)")]);
    assert!(reaches(&listener)?);
    block(&control, PEER)?;
    assert!(!reaches(&listener)?);
    let of = control.filtering();
    assert!(of.blocked == 1 && of.drops.iter().any(|(why, packets)| *why == "shunned_ip" && *packets > 0));
    assert!(control.busiest().iter().any(|(ip, packets)| ip.to_string() == PEER && *packets > 0));
    assert!(control.measures().drops.iter().map(|(_, packets)| packets).sum::<u64>() > 0);

    // Changed without being attached anew: what it counted is still there.
    let port = i32::from(listener.local_addr()?.port());
    let closed = |c: &mut EbpfConfig| {
        (c.xdp_rate_limit, c.mgmt_port) = (true, port);
        (c.enable_mgmt_whitelist, c.mgmt_whitelist_ips) = (true, vec!["192.0.2.0/24".into()]);
    };
    assert_eq!(ask(&control, closed)?, Vec::<String>::new());
    assert!(!reaches(&listener)? && control.filtering().blocked == 0);
    let drops = control.filtering().drops;
    assert!(
        drops.iter().filter(|(_, packets)| *packets > 0).map(|(why, _)| *why).eq(["shunned_ip", "invalid_port_knock"]),
        "{drops:?}"
    );
    let opened = |c: &mut EbpfConfig| {
        closed(c);
        c.mgmt_whitelist_ips = vec!["10.77.0.0/24".into()];
    };
    ask(&control, opened)?;
    assert!(reaches(&listener)?);

    assert_eq!(ask(&control, |c| c.enabled = false)?, ["the filter in the kernel is gone"]);
    assert!(place(&control).is_none() && !run(&format!("ip link show {CARD} | grep -q xdp"))?);
    Ok(())
}

#[test]
#[ignore = "needs the rights of the kernel: scripts/kernel-check.sh"]
fn it_comes_back_with_a_card_and_goes_behind_a_driver_that_cannot() -> Outcome {
    let dir = Dir::new()?;
    let control = started(&dir)?;
    block(&control, PEER)?;
    ask(&control, |c| c.tc_filtering = true)?;
    assert_eq!(place(&control), Some((CARD.into(), "tcx")));
    let listener = TcpListener::bind((HERE, 0))?;
    assert!(!reaches(&listener)?);

    let again = "ip link del gk0; ip link add gk0 type veth peer name gk1 netns gk-peer && ip addr add 10.77.0.1/24 dev gk0 && \
                 ip link set gk0 mtu 9000 up && ip netns exec gk-peer sh -c 'ip addr add 10.77.0.2/24 dev gk1; ip link set gk1 mtu 9000 up'";
    assert!(run(again)? && reaches(&listener)?);
    assert_eq!(tend(&control), [format!("the filter in the kernel is attached to {CARD} (tcx)")]);
    assert!(!reaches(&listener)?);

    // A page holds no such packet, so this driver does not run it.
    let told = ask(&control, |c| c.xdp_ip_shunning = true)?;
    assert!(told.iter().any(|told| told.contains("MTU of 9000")), "{told:?}");
    assert_eq!(place(&control), Some((CARD.into(), "tcx")));
    assert!(!reaches(&listener)? && control.filtering().why.is_some());
    ask(&control, |c| (c.xdp_ip_shunning, c.allow_generic_xdp) = (true, true))?;
    assert_eq!(place(&control), Some((CARD.into(), "generic")));
    assert!(!reaches(&listener)?);
    control.release_kernel();
    assert!(reaches(&listener)?);
    Ok(())
}

/// Sends a long packet whose first 14 bytes alone are where a program can
/// read them, as some drivers hand them over.
const SPLIT: &str = r#"
import socket, struct
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.setsockopt(263, 15, 1)
s.bind(("gk1", 0x0800))
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 6000, 1, 0, 64, 17, 0, socket.inet_aton("10.77.0.2"), socket.inet_aton("10.77.0.1"))
s.send(struct.pack("=BBHHHH", 0, 0, 14, 0, 0, 0) + b"\xff" * 12 + b"\x08\x00" + ip + bytes(5980))
"#;

#[test]
#[ignore = "needs the rights of the kernel: scripts/kernel-check.sh"]
fn a_packet_whose_header_is_elsewhere_is_read_all_the_same() -> Outcome {
    let dir = Dir::new()?;
    let control = started(&dir)?;
    block(&control, PEER)?;
    assert!(run("ip link set gk0 mtu 9000 && ip netns exec gk-peer ip link set gk1 mtu 9000")?);
    ask(&control, |c| c.tc_filtering = true)?;
    let dropped = || control.filtering().drops.iter().map(|(_, packets)| packets).sum::<u64>();
    let before = dropped();
    let mut sender =
        Command::new("ip").args(["netns", "exec", "gk-peer", "python3", "-c", SPLIT]).stderr(Stdio::piped()).spawn()?;
    let mut said = String::new();
    sender.stderr.take().ok_or("no output")?.read_to_string(&mut said)?;
    assert!(sender.wait()?.success(), "{said}");
    assert_eq!(dropped(), before + 1);
    Ok(())
}
