// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where the gateway takes traffic in.

use std::net::IpAddr;

use beerus::Result;
use gateon_proto::v1::EntryPoint;
use gateon_proto::v1::entry_point::{Protocol, Type};

use super::fail::invalid;
use super::target;

/// The dedicated management listener is known by this id, so an entrypoint
/// that took it would serve the dashboard to its own clients.
const RESERVED: &str = "management";

/// An entrypoint's address: a host, empty for every address, and a port.
///
/// # Errors
/// When it is not one.
pub fn address(entrypoint: &EntryPoint) -> Result<(&str, u16)> {
    place(&entrypoint.address)
}

/// As [`address`], of the address alone.
///
/// # Errors
/// When it is not one.
pub fn place(text: &str) -> Result<(&str, u16)> {
    let text = text.trim();
    if text.is_empty() {
        return Err(invalid("missing address"));
    }
    let read = match text.strip_prefix(':') {
        Some(port) if port.bytes().all(|b| b.is_ascii_digit()) => port.parse().ok().map(|port| ("", port)),
        _ => target::split(text).and_then(|(host, port)| Some((host, port?))),
    };
    read.filter(|(_, port)| *port != 0)
        .ok_or_else(|| invalid(format!("address {text:?} is not host:port, such as :443 or 10.0.0.1:443")))
}

/// Fills in what follows from the rest: the transports, and the kind.
///
/// # Errors
/// When it cannot be listened on.
pub fn settle(entrypoint: &mut EntryPoint) -> Result<()> {
    if entrypoint.id == RESERVED {
        return Err(invalid(format!("entrypoint id {RESERVED:?} is reserved for the management listener")));
    }
    let (_, port) = address(entrypoint)?;
    for (name, value) in [
        ("read timeout", entrypoint.read_timeout_ms),
        ("write timeout", entrypoint.write_timeout_ms),
        ("connection limit", entrypoint.max_connections),
    ] {
        if value < 0 {
            return Err(invalid(format!("{name} is {value}; it is 0, for the usual one, or more")));
        }
    }
    if entrypoint.protocols.is_empty() {
        // Files from before there could be two have the one.
        entrypoint.protocols.push(entrypoint.protocol);
    }
    let is_http = matches!(port, 80 | 443 | 8080 | 8443) || entrypoint.tls.as_ref().is_some_and(|tls| tls.enabled);
    let (has_tcp, has_udp) = (has(entrypoint, Protocol::TcpProto), has(entrypoint, Protocol::UdpProto));
    entrypoint.r#type = match (has_tcp, has_udp) {
        (_, true) if is_http => Type::Http3,
        (true, _) if is_http => Type::Http,
        (true, _) => Type::Tcp,
        _ => Type::Udp,
    };
    Ok(())
}

fn has(entrypoint: &EntryPoint, protocol: Protocol) -> bool {
    entrypoint.protocols.contains(&protocol)
}

/// Whether two entrypoints want the same socket.
pub fn is_clash(a: &EntryPoint, b: &EntryPoint) -> bool {
    let (Ok(a_at), Ok(b_at)) = (address(a), address(b)) else { return false };
    let shares = [Protocol::TcpProto, Protocol::UdpProto].into_iter().any(|p| has(a, p) && has(b, p));
    shares && overlap(a_at, b_at)
}

/// Whether an entrypoint wants the management listener's socket.
pub fn is_management(entrypoint: &EntryPoint, management: (IpAddr, u16)) -> bool {
    let (ip, port) = (management.0.to_string(), management.1);
    has(entrypoint, Protocol::TcpProto) && address(entrypoint).is_ok_and(|at| overlap(at, (&ip, port)))
}

fn overlap(a: (&str, u16), b: (&str, u16)) -> bool {
    let is_every = |host: &str| host.is_empty() || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified());
    a.1 == b.1 && (is_every(a.0) || is_every(b.0) || a.0.eq_ignore_ascii_case(b.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateon_proto::v1::TlsConfig;

    fn at(address: &str, protocols: &[Protocol]) -> EntryPoint {
        EntryPoint { address: address.into(), protocols: protocols.to_vec(), ..EntryPoint::default() }
    }

    #[test]
    fn an_entrypoint_can_be_listened_on() {
        use Protocol::{TcpProto, UdpProto};
        for (address, protocols, tls, kind) in [
            (":80", vec![], false, Type::Http),
            ("0.0.0.0:443", vec![TcpProto, UdpProto], true, Type::Http3),
            ("[::]:9000", vec![TcpProto], false, Type::Tcp),
            (":9000", vec![TcpProto], true, Type::Http),
            ("localhost:53", vec![UdpProto], false, Type::Udp),
        ] {
            let mut entrypoint = at(address, &protocols);
            entrypoint.tls = tls.then(|| TlsConfig { enabled: true, ..TlsConfig::default() });
            assert!(settle(&mut entrypoint).is_ok() && entrypoint.r#type == kind, "{address}: {:?}", entrypoint.r#type);
        }
        for address in ["", "nowhere", ":", ":0", ":http", ":99999", "10.0.0.1", "1.2.3:80", "http://a:80"] {
            assert!(settle(&mut at(address, &[])).is_err(), "{address}");
        }
        assert!(settle(&mut EntryPoint { id: RESERVED.into(), ..at(":80", &[]) }).is_err());
        assert!(settle(&mut EntryPoint { read_timeout_ms: -1, ..at(":80", &[]) }).is_err());
    }

    #[test]
    fn two_cannot_have_one_socket() {
        use Protocol::{TcpProto, UdpProto};
        for (a, b, clash) in [
            (at(":80", &[TcpProto]), at("10.0.0.1:80", &[TcpProto]), true),
            (at("10.0.0.1:80", &[TcpProto]), at("10.0.0.2:80", &[TcpProto]), false),
            (at(":53", &[TcpProto]), at(":53", &[UdpProto]), false),
            (at("0.0.0.0:53", &[TcpProto, UdpProto]), at("[::1]:53", &[UdpProto]), true),
            (at(":80", &[TcpProto]), at(":81", &[TcpProto]), false),
        ] {
            assert_eq!(is_clash(&a, &b), clash, "{} {}", a.address, b.address);
        }
        let home = (IpAddr::from([127, 0, 0, 1]), 8080);
        assert!(is_management(&at(":8080", &[TcpProto]), home) && !is_management(&at("10.0.0.1:8080", &[TcpProto]), home));
        assert!(!is_management(&at(":8080", &[UdpProto]), home));
    }
}
