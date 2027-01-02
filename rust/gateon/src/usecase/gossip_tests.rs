// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Gateways that hear of each other's clients.

use std::net::{IpAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use beerus::{Error, Result};
use gateon_proto::v1::HaConfig;
use kinetio::time::sleep;

use super::conduct::Fault;
use super::control::Control;
use super::gossip::Talking;
use super::object_tests::started_in;
use super::settings_tests::note;
use crate::domain::network::Network;
use crate::scratch;

const PASS: &str = "correct horse battery";

/// A gateway that listens at this port, and the job that talks for it.
struct Gateway {
    control: Arc<Control>,
    talking: Talking,
    /// What it keeps, as long as it is there.
    _dir: scratch::Dir,
}

fn free() -> Result<u16> {
    Ok(UdpSocket::bind("127.0.0.1:0")?.local_addr()?.port())
}

impl Gateway {
    fn new(name: &str, port: u16, peers: &[u16], password: &str) -> Result<Self> {
        Self::careful(name, port, peers, password, "")
    }

    /// One that never turns this address away.
    fn careful(name: &str, port: u16, peers: &[u16], password: &str, spared: &str) -> Result<Self> {
        let dir = scratch::Dir::new()?;
        let control = started_in(&dir, |env| {
            env.traces.node = Some(name.to_owned());
            env.never_blocked = Network::parse(spared).into_iter().collect();
        })?;
        let mut config = control.show_settings(true);
        config.ha = Some(HaConfig {
            enabled: true,
            enable_gossip: true,
            auth_pass: password.into(),
            gossip_bind_addr: "127.0.0.1".into(),
            gossip_bind_port: port.into(),
            gossip_peers: peers.iter().map(|port| format!("127.0.0.1:{port}")).collect(),
            ..HaConfig::default()
        });
        control.save_settings(config, true, note())?;
        Ok(Self { control, talking: Talking::default(), _dir: dir })
    }

    async fn turn(&mut self) {
        self.control.gossip(&mut self.talking).await;
    }

    fn members(&self) -> Vec<String> {
        self.control.conduct.gossip.status().member_names
    }
}

/// Lets them talk until it is so, or for so many turns.
async fn until(all: &mut [&mut Gateway], turns: usize, is_so: impl Fn(&[&mut Gateway]) -> bool) -> bool {
    for _ in 0..turns {
        for one in all.iter_mut() {
            one.turn().await;
        }
        if is_so(all) {
            return true;
        }
        sleep(Duration::from_millis(5)).await;
    }
    false
}

#[test]
fn who_is_turned_away_at_one_gateway_is_at_all_of_them() -> Result<()> {
    kinetio::block_on(async {
        let (ports, guest): (_, IpAddr) = ([free()?, free()?, free()?], [203, 0, 113, 9].into());
        let [one, two, three] = ports;
        // The third knows one, and the first knows nobody.
        let mut a = Gateway::new("a", one, &[], PASS)?;
        let mut b = Gateway::new("b", two, &[one, two], PASS)?;
        a.turn().await;
        a.control.fault([203, 0, 113, 1].into(), Fault::Attack, 30.0);
        let is_told = |all: &[&mut Gateway]| all.iter().all(|one| one.control.threat([203, 0, 113, 1].into()) > 29.0);
        // It did that before anybody was there to hear of it.
        for _ in 0..4 {
            a.turn().await;
        }
        assert!(until(&mut [&mut a, &mut b], 400, is_told).await, "who is new learns what there was");
        let mut c = Gateway::new("c", three, &[two], PASS)?;
        let all_there = |all: &[&mut Gateway]| all.iter().all(|one| one.members().len() == 3);
        assert!(until(&mut [&mut a, &mut b, &mut c], 800, all_there).await, "{:?}", [a.members(), b.members(), c.members()]);
        assert_eq!(a.members(), ["a", "b", "c"]);
        c.control.ban(guest);
        let is_barred = |all: &[&mut Gateway]| all.iter().all(|one| one.control.is_banned(guest));
        assert!(until(&mut [&mut a, &mut b, &mut c], 400, is_barred).await);
        let told = a.control.reputations(0).reputations.into_iter().find(|one| one.fingerprint == guest.to_string());
        let told = told.ok_or_else(|| Error::internal_msg("it is not listed"))?;
        assert_eq!((told.score, told.history), (0.0, vec!["reported by another gateway".to_owned()]));
        b.control.forgive(guest);
        let is_free =
            |all: &[&mut Gateway]| all.iter().all(|one| !one.control.is_banned(guest) && one.control.threat(guest) == 0.0);
        assert!(until(&mut [&mut a, &mut b, &mut c], 400, is_free).await, "who is let in at one is at all");
        let status = b.control.conduct.gossip.status();
        assert!(status.enabled && status.messages_sent > 0 && status.messages_received > 0, "{status:?}");
        Ok(())
    })
}

#[test]
fn what_was_said_once_counts_once_and_not_of_whom_it_cannot_be() -> Result<()> {
    kinetio::block_on(async {
        let (one, two) = (free()?, UdpSocket::bind("127.0.0.1:0")?);
        two.set_nonblocking(true)?;
        let (ours, guest): (IpAddr, IpAddr) = ([203, 0, 113, 7].into(), [203, 0, 113, 9].into());
        let mut a = Gateway::careful("a", one, &[], PASS, "203.0.113.7")?;
        let mut b = Gateway::new("b", free()?, &[two.local_addr()?.port()], PASS)?;
        a.turn().await;
        b.turn().await;
        assert!([ours, guest].into_iter().all(|who| b.control.ban(who).is_some()));
        // Between them, somebody says everything three times.
        let (mut said, mut packet) = (0, [0; 2_000]);
        for _ in 0..200 {
            b.turn().await;
            while let Ok((length, _)) = two.recv_from(&mut packet) {
                said += 1;
                for _ in 0..3 {
                    two.send_to(packet.get(..length).unwrap_or_default(), ("127.0.0.1", one))?;
                }
            }
            a.turn().await;
            if a.control.is_banned(guest) {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
        assert!(a.control.is_banned(guest) && !a.control.is_banned(ours));
        assert_eq!(a.control.conduct.gossip.status().messages_received, said);
        Ok(())
    })
}

#[test]
fn who_does_not_know_the_password_is_not_heard() -> Result<()> {
    kinetio::block_on(async {
        let (one, two, guest): (_, _, IpAddr) = (free()?, free()?, [203, 0, 113, 9].into());
        let mut a = Gateway::new("a", one, &[two], PASS)?;
        let mut b = Gateway::new("b", two, &[one], "some other password")?;
        b.turn().await;
        b.control.ban(guest);
        assert!(!until(&mut [&mut a, &mut b], 20, |all| all.iter().all(|one| one.control.is_banned(guest))).await);
        assert_eq!((a.members(), a.control.conduct.gossip.status().messages_received), (vec!["a".to_owned()], 0));
        // Switched off, nothing is kept for anybody.
        let mut config = b.control.show_settings(true);
        config.ha = Some(HaConfig::default());
        b.control.save_settings(config, true, note())?;
        b.turn().await;
        assert!(!b.control.conduct.gossip.status().enabled && b.members().is_empty());
        assert!(UdpSocket::bind(("127.0.0.1", two)).is_ok(), "the port is free again");
        Ok(())
    })
}
