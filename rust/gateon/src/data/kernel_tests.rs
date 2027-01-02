// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the filter does with packets, as the kernel runs it. They need its
//! rights, so `scripts/kernel-check.sh` runs them, and nothing else does.

use std::net::{Ipv4Addr, Ipv6Addr};

use aya::TestRun;
use aya::programs::TestRunOptions;

use super::*;

type Failure = Box<dyn std::error::Error>;
type Outcome<T = ()> = std::result::Result<T, Failure>;

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const TCP: u8 = 6;
const UDP: u8 = 17;

/// A filter with both of its programs in the kernel, attached to nothing.
struct Bench(Filter);

impl Bench {
    fn with(rules: Rules) -> Outcome<Self> {
        let mut filter = Filter::load()?;
        let wire: &mut Xdp = filter.program.program_mut(WIRE).ok_or("no program")?.try_into()?;
        wire.load()?;
        let ingress: &mut SchedClassifier = filter.program.program_mut(INGRESS).ok_or("no program")?.try_into()?;
        ingress.load()?;
        filter.tell(&rules)?;
        Ok(Self(filter))
    }

    /// Whether a packet passes both programs, which have to agree.
    fn passes(&self, packet: &[u8]) -> Outcome<bool> {
        let options = || {
            let mut options = TestRunOptions::new();
            options.data_in = Some(packet);
            options
        };
        let wire: &Xdp = self.0.program.program(WIRE).ok_or("no program")?.try_into()?;
        let ingress: &SchedClassifier = self.0.program.program(INGRESS).ok_or("no program")?.try_into()?;
        // 2 passes it on in the one, and 0 in the other.
        let (wire, ingress) = (wire.test_run(options())?.return_value == 2, ingress.test_run(options())?.return_value == 0);
        if wire == ingress { Ok(wire) } else { Err(format!("driver: {wire}, behind it: {ingress}").into()) }
    }

    /// The same of the program in the driver alone, for what counts packets.
    fn passes_wire(&self, packet: &[u8]) -> Outcome<bool> {
        let wire: &Xdp = self.0.program.program(WIRE).ok_or("no program")?.try_into()?;
        let mut options = TestRunOptions::new();
        options.data_in = Some(packet);
        Ok(wire.test_run(options)?.return_value == 2)
    }
}

/// The header of TCP or UDP.
fn inner(port: u16, flags: u8) -> Vec<u8> {
    let [high, low] = port.to_be_bytes();
    vec![0x30, 0x39, high, low, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 1, 0, 0, 0, 0, 0]
}

/// An IPv4 packet with so many words of options, which says it is this part.
fn v4(from: [u8; 4], kind: u8, (options, part): (u8, u16), carried: &[u8]) -> Vec<u8> {
    let [high, low] = part.to_be_bytes();
    let mut packet = vec![0xff; 12];
    packet.extend([8, 0, 0x45 + options, 0, 0, 40, 0, 0, high, low, 64, kind, 0, 0]);
    packet.extend(from);
    packet.extend([10, 9, 9, 9]);
    packet.extend(std::iter::repeat_n(1, usize::from(options) * 4));
    packet.extend(carried);
    packet
}

fn tcp(from: [u8; 4], port: u16, flags: u8) -> Vec<u8> {
    v4(from, TCP, (0, 0), &inner(port, flags))
}

fn v6(from: &str, next: u8, carried: &[u8]) -> Outcome<Vec<u8>> {
    let mut packet = vec![0xff; 12];
    packet.extend([0x86, 0xdd, 0x60, 0, 0, 0, 0, 20, next, 64]);
    packet.extend(from.parse::<Ipv6Addr>()?.octets());
    packet.extend([0xfd; 16]);
    packet.extend(carried);
    Ok(packet)
}

fn networks(all: &[&str]) -> Outcome<BTreeSet<(IpAddr, u8)>> {
    all.iter().map(|text| Ok(Network::parse(text).ok_or("no network")?.prefix())).collect()
}

const A: [u8; 4] = [203, 0, 113, 7];
const B: [u8; 4] = [203, 0, 113, 8];

#[test]
#[ignore = "needs the rights of the kernel: scripts/kernel-check.sh"]
fn who_is_blocked_is_dropped_and_nobody_else() -> Outcome {
    let mut bench = Bench::with(Rules { spared: networks(&["198.51.100.0/24"])?, ..Rules::default() })?;
    let blocked: BTreeSet<IpAddr> = [A.into(), [198, 51, 100, 9].into(), "2001:db8:0:1::".parse()?].into();
    assert_eq!(bench.0.block(&blocked)?, 0);
    assert!(!bench.passes(&tcp(A, 443, ACK))? && bench.passes(&tcp(B, 443, ACK))?);
    assert!(!bench.passes(&v4(A, UDP, (0, 0), &inner(443, 0)))?);
    assert!(!bench.passes(&v4(A, UDP, (0, 0x2001), &[1; 8]))?, "a later part");
    // A client has all of a /64, and the next one is somebody else's.
    assert!(!bench.passes(&v6("2001:db8:0:1:9::5", TCP, &inner(443, ACK))?)?);
    assert!(bench.passes(&v6("2001:db8:0:2::5", TCP, &inner(443, ACK))?)?);
    assert!(bench.passes(&tcp([198, 51, 100, 9], 443, ACK))?, "a proxy is never blocked");
    assert_eq!(bench.0.drops(), [8, 0, 0, 0, 0]);
    assert_eq!(bench.0.blocked(), 3);
    assert_eq!(bench.0.busiest(1), [(Ipv4Addr::from(A).into(), 6)]);

    bench.0.block(&[B.into()].into())?;
    assert!(bench.passes(&tcp(A, 443, ACK))? && !bench.passes(&tcp(B, 443, ACK))?);
    assert!(bench.passes(&v6("2001:db8:0:1:9::5", TCP, &inner(443, ACK))?)?);
    Ok(())
}

#[test]
#[ignore = "needs the rights of the kernel: scripts/kernel-check.sh"]
fn the_port_of_the_dashboard_is_open_to_those_on_the_list() -> Outcome {
    let listed = networks(&["10.1.0.0/16", "2001:db8:5::/48"])?;
    let mut bench = Bench::with(Rules { port: 8080, listed, ..Rules::default() })?;
    bench.0.block(&[[10, 1, 2, 3].into()].into())?;
    assert!(bench.passes(&tcp([10, 1, 2, 3], 8080, SYN))?, "a block locks nobody out of the dashboard");
    assert!(!bench.passes(&tcp([10, 1, 2, 3], 443, ACK))?);
    assert!(!bench.passes(&tcp([10, 2, 0, 1], 8080, SYN))? && bench.passes(&tcp([10, 2, 0, 1], 443, SYN))?);
    assert!(bench.passes(&v4([10, 2, 0, 1], UDP, (0, 0), &inner(8080, 0)))?, "the dashboard is at TCP");
    assert!(bench.passes(&v6("2001:db8:5:9::1", TCP, &inner(8080, SYN))?)?);
    assert!(!bench.passes(&v6("2001:db8:6::1", TCP, &inner(8080, SYN))?)?);
    // Behind a header that is not understood the port could be that one.
    assert!(!bench.passes(&v6("2001:db8:6::1", 60, &[TCP, 0, 1, 4, 0, 0, 0, 0])?)?);
    assert!(bench.passes(&v6("2001:db8:6::1", 58, &[135, 0, 0, 0])?)?, "neighbours have to be found");
    // The first part has the port, however short it is.
    let port: Vec<u8> = inner(8080, SYN).into_iter().take(8).collect();
    assert!(!bench.passes(&v4([10, 2, 0, 1], TCP, (0, 0x2000), &port))?);
    Ok(())
}

#[test]
#[ignore = "needs the rights of the kernel: scripts/kernel-check.sh"]
fn a_knock_opens_it_to_who_knocked() -> Outcome {
    let opens = |sequence: &[u16], knocks: &[u16]| -> Outcome<bool> {
        let bench = Bench::with(Rules { port: 8080, knock: sequence.to_vec(), ..Rules::default() })?;
        assert!(!bench.passes_wire(&tcp(A, 8080, SYN))?);
        for port in knocks {
            assert!(!bench.passes_wire(&tcp(A, *port, SYN))?, "a knock is not answered");
        }
        assert!(!bench.passes_wire(&tcp(B, 8080, SYN))?, "only who knocked");
        bench.passes_wire(&tcp(A, 8080, SYN))
    };
    assert!(opens(&[7001, 7002, 7003], &[7001, 7002, 7003])?);
    assert!(opens(&[7001], &[7001])?);
    assert!(opens(&[1, 2, 3, 4, 5, 6, 7, 8], &[1, 2, 3, 4, 5, 6, 7, 8])?);
    assert!(!opens(&[7001, 7002, 7003], &[7001, 7002])?);
    assert!(!opens(&[7001, 7002, 7003], &[7001, 7003, 7002])?);
    assert!(!opens(&[7001, 7002, 7003], &[7003, 7002, 7001])?);
    Ok(())
}

#[test]
#[ignore = "needs the rights of the kernel: scripts/kernel-check.sh"]
fn a_port_that_is_not_used_shuts_again() -> Outcome {
    let rules = Rules { port: 8080, knock: vec![7001], ..Rules::default() };
    let mut bench = Bench::with(rules.clone())?;
    bench.passes_wire(&tcp(A, 7001, SYN))?;
    assert!(bench.passes_wire(&tcp(A, 8080, SYN))? && bench.passes_wire(&tcp(A, 8080, ACK))?);
    // So much has passed since by now.
    bench.0.array("settings")?.set(0, &settings(&rules, 1), 0)?;
    assert!(!bench.passes_wire(&tcp(A, 8080, ACK))?);
    bench.passes_wire(&tcp(A, 7001, SYN))?;
    bench.0.array("settings")?.set(0, &settings(&rules, UNUSED), 0)?;
    assert!(bench.passes_wire(&tcp(A, 8080, SYN))?);
    Ok(())
}

#[test]
#[ignore = "needs the rights of the kernel: scripts/kernel-check.sh"]
fn only_what_is_for_the_gateway_is_limited() -> Outcome {
    let rules = Rules { packets: 100, served: [443].into(), spared: networks(&["203.0.113.8"])?, ..Rules::default() };
    let bench = Bench::with(rules)?;
    let passed =
        |packet: &[u8]| -> Outcome<usize> { (0..400).try_fold(0, |sum, _| Ok(sum + usize::from(bench.passes_wire(packet)?))) };
    // 64 at once, and one in ten milliseconds; 400 take far less than a second.
    let limited = passed(&tcp(A, 443, ACK))?;
    assert!((64..200).contains(&limited), "{limited}");
    assert_eq!(passed(&tcp(A, 50_000, ACK))?, 400, "what a backend answers");
    assert_eq!(passed(&tcp(B, 443, ACK))?, 400, "a proxy");
    let limited = passed(&v6("2001:db8::1", UDP, &inner(443, 0))?)?;
    assert!((64..200).contains(&limited), "{limited}");
    let [_, _, limited, ..] = bench.0.drops();
    assert!(limited >= 400, "{limited}");
    Ok(())
}

#[test]
#[ignore = "needs the rights of the kernel: scripts/kernel-check.sh"]
fn a_flood_of_connections_ends_and_a_split_or_odd_one_never_begins() -> Outcome {
    let bench = Bench::with(Rules::default())?;
    let passed = (0..200).try_fold(0, |sum, _| Ok::<_, Failure>(sum + usize::from(bench.passes_wire(&tcp(A, 443, SYN))?)))?;
    assert_eq!(passed, 64);
    assert!(bench.passes_wire(&tcp(B, 443, SYN))?);
    assert!(bench.passes_wire(&tcp(A, 443, ACK))? && bench.passes_wire(&tcp(A, 443, SYN))?, "one was finished");

    // IP options on what opens a connection, or may.
    assert!(!bench.passes(&v4(B, TCP, (1, 0), &inner(443, SYN)))? && !bench.passes(&v4(B, TCP, (10, 0), &inner(443, SYN)))?);
    let first: Vec<u8> = inner(443, SYN).into_iter().take(8).collect();
    assert!(!bench.passes(&v4(B, TCP, (1, 0x2000), &first))?);
    assert!(bench.passes(&v4(B, TCP, (1, 0), &inner(443, ACK)))? && bench.passes(&v4(B, UDP, (1, 0), &inner(443, 0)))?);
    Ok(())
}

#[test]
#[ignore = "needs the rights of the kernel: scripts/kernel-check.sh"]
fn it_can_be_told_again_and_again() -> Outcome {
    let rules = |listed: &[&str], knock: &[u16]| -> Outcome<Rules> {
        Ok(Rules { port: 8080, listed: networks(listed)?, knock: knock.to_vec(), ..Rules::default() })
    };
    let mut bench = Bench::with(rules(&["203.0.113.0/24"], &[7001])?)?;
    assert!(bench.passes(&tcp(A, 8080, SYN))?);
    bench.0.tell(&rules(&["203.0.113.8"], &[])?)?;
    assert!(!bench.passes(&tcp(A, 8080, SYN))? && bench.passes(&tcp(B, 8080, SYN))?);
    assert!(bench.passes(&tcp(A, 7001, SYN))?, "nobody knocks any more");
    bench.0.tell(&Rules::default())?;
    assert!(bench.passes(&tcp(A, 8080, SYN))?);
    // More than there is room for is refused by name, and the next time as well.
    let many: BTreeSet<(IpAddr, u8)> = (0..1_025_u32).map(|n| (Ipv4Addr::from(n << 8).into(), 24)).collect();
    for _ in 0..2 {
        let told = bench.0.tell(&Rules { spared: many.clone(), ..Rules::default() });
        assert!(told.is_err_and(|e| e.to_string().contains("never blocked")));
    }
    bench.0.tell(&rules(&["203.0.113.7"], &[])?)?;
    assert!(bench.passes(&tcp(A, 8080, SYN))? && !bench.passes(&tcp(B, 8080, SYN))?);
    // None of those that there was room for is spared still.
    bench.0.block(&[[0, 0, 5, 1].into()].into())?;
    assert!(!bench.passes(&tcp([0, 0, 5, 1], 443, ACK))?);
    Ok(())
}
