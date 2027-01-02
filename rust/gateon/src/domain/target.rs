// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where a backend is, and where none may be.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use beerus::Result;

use super::fail::invalid;

/// The machine's own identity service at each cloud: whoever reads it is the
/// machine.
const METADATA: [IpAddr; 8] = [
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), // AWS, GCP, Azure, Oracle, DigitalOcean, OpenStack
    IpAddr::V4(Ipv4Addr::new(169, 254, 170, 2)),   // AWS ECS
    IpAddr::V4(Ipv4Addr::new(169, 254, 170, 23)),  // AWS EKS
    IpAddr::V4(Ipv4Addr::new(169, 254, 0, 23)),    // Tencent
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)), // Alibaba
    IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),   // Azure WireServer
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)), // AWS
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x23)), // AWS EKS
];
const METADATA_NAMES: [&str; 6] = [
    "metadata.google.internal",
    "metadata.goog",
    "instance-data.ec2.internal",
    "metadata.tencentyun.com",
    "metadata.platformequinix.com",
    "metadata.packet.net",
];

/// How a backend is spoken to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// HTTP/1.1.
    Http,
    /// HTTP over TLS.
    Https,
    /// HTTP/2 over TLS.
    H2,
    /// HTTP/2 without TLS.
    H2c,
    /// HTTP/3.
    H3,
    /// A TCP stream.
    Tcp,
    /// UDP datagrams.
    Udp,
}

impl Scheme {
    fn parse(text: &str) -> Option<Self> {
        Some(match text.to_ascii_lowercase().as_str() {
            "http" | "ws" => Self::Http,
            "https" | "wss" => Self::Https,
            "h2" => Self::H2,
            "h2c" => Self::H2c,
            "h3" => Self::H3,
            "tcp" => Self::Tcp,
            "udp" => Self::Udp,
            _ => return None,
        })
    }

    /// The port of an address that names none.
    fn port(self) -> Option<u16> {
        match self {
            Self::Http | Self::H2c => Some(80),
            Self::Https | Self::H2 | Self::H3 => Some(443),
            Self::Tcp | Self::Udp => None,
        }
    }

    /// Whether it is bytes or datagrams that are passed on, and not requests.
    pub fn is_stream(self) -> bool {
        matches!(self, Self::Tcp | Self::Udp)
    }

    /// Whether it runs on UDP.
    pub fn is_datagram(self) -> bool {
        matches!(self, Self::H3 | Self::Udp)
    }
}

/// One backend's address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// How it is spoken to.
    pub scheme: Scheme,
    /// A name or an address, without brackets.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// What its paths start with; empty or starting with a slash.
    pub base: String,
}

impl Target {
    /// The host, and the port when it is not the scheme's own.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.scheme.port() == Some(self.port) { host } else { format!("{host}:{}", self.port) }
    }

    /// Reads a target: `scheme://host[:port][/base]`, or `host:port` for a
    /// service of `usual`.
    ///
    /// # Errors
    /// What is wrong with it.
    pub fn parse(text: &str, usual: Scheme) -> Result<Self> {
        let text = text.trim();
        let refused = |why: &str| invalid(format!("target {text:?} {why}"));
        let (scheme, rest) = match text.split_once("://") {
            Some((scheme, rest)) => {
                let known = Scheme::parse(scheme);
                (known.ok_or_else(|| refused("is not http, https, h2, h2c, h3, tcp or udp"))?, rest)
            }
            None => (usual, text),
        };
        if scheme.is_stream() != usual.is_stream() || (usual.is_stream() && scheme != usual) {
            return Err(refused("is of another kind than its service"));
        }
        let (authority, base) = rest.find('/').and_then(|at| rest.split_at_checked(at)).unwrap_or((rest, ""));
        if base.contains(['?', '#', '\\']) || base.contains(char::is_whitespace) || (scheme.is_stream() && !base.is_empty()) {
            return Err(refused("has something after its address that no backend is given"));
        }
        let (host, port) = split(authority).ok_or_else(|| refused("names no host and port that could be connected to"))?;
        let port = port.or(scheme.port()).ok_or_else(|| refused("names no port"))?;
        Ok(Self { scheme, host: host.to_ascii_lowercase(), port, base: base.trim_end_matches('/').into() })
    }

    /// Refuses what no backend may be: a cloud's metadata service, or the
    /// gateway's own management listener, which would trust the connection
    /// for coming from this host. A name is resolved when it is connected
    /// to, and that address is judged then.
    ///
    /// # Errors
    /// Which of the two it is.
    pub fn check(&self, management: u16, may_be_link_local: bool) -> Result<()> {
        let at: Option<IpAddr> = self.host.parse().ok();
        let name = self.host.trim_end_matches('.');
        if at.map_or_else(|| is_metadata_host(name), |ip| is_metadata(ip, may_be_link_local)) {
            return Err(invalid(format!(
                "target {} is a cloud's metadata service: behind a route it would hand this machine's credentials to whoever asks",
                self.host
            )));
        }
        let is_here = at.map_or(name == "localhost" || name.ends_with(".localhost"), is_here);
        if !self.scheme.is_datagram() && self.port == management && is_here {
            return Err(invalid(format!(
                "target {}:{} is this gateway's own management listener; to reach it through an entrypoint, turn on public management",
                self.host, self.port
            )));
        }
        Ok(())
    }
}

/// A host and its port out of `host`, `host:port`, `[v6]` or `[v6]:port`.
///
/// A last label of digits is an address in some old spelling, such as
/// `2130706433` or `0x7f.1`. It has to be a whole one: a resolver would read
/// it in a way this does not show.
pub fn split(authority: &str) -> Option<(&str, Option<u16>)> {
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => {
            let (host, rest) = rest.split_once(']')?;
            host.parse::<Ipv6Addr>().ok()?;
            (host, if rest.is_empty() { None } else { Some(rest.strip_prefix(':')?) })
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = match port {
        Some(port) if port.bytes().all(|b| b.is_ascii_digit()) => Some(port.parse().ok().filter(|p| *p != 0)?),
        Some(_) => return None,
        None => None,
    };
    let last = host.trim_end_matches('.').rsplit('.').next().unwrap_or_default();
    let is_number = last.bytes().all(|b| b.is_ascii_digit()) || last.to_ascii_lowercase().starts_with("0x");
    let is_address = host.parse::<IpAddr>().is_ok();
    let is_name = || host.len() <= 253 && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) && !is_number;
    (is_address || is_name()).then_some((host, port))
}

/// Whether a name or an address is a cloud's metadata service.
pub fn is_metadata_host(host: &str) -> bool {
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    host.parse().map_or_else(|_| METADATA_NAMES.contains(&name.as_str()), |ip| is_metadata(ip, false))
}

/// The address that is reached: the IPv4 one, where an IPv6 address only
/// carries it.
fn carried(ip: IpAddr) -> IpAddr {
    let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
    match ip.to_canonical() {
        IpAddr::V6(v6) => match (v6.segments(), v6.octets()) {
            // NAT64 has it in its last four bytes, 6to4 after the first two.
            ([0x64, 0xff9b, 0, 0, 0, 0, ..], [.., a, b, c, d]) | ([0x2002, ..], [_, _, a, b, c, d, ..]) => v4(a, b, c, d),
            _ => ip,
        },
        ip => ip,
    }
}

/// Where an address leads, for a connection that somebody asks the gateway
/// to make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The Internet.
    Public,
    /// This network.
    Private,
    /// This host.
    Loopback,
    /// Nowhere a service is: metadata services, link-local, multicast, and
    /// what is reserved.
    Nowhere,
}

impl Reach {
    /// Where `ip` leads.
    pub fn of(ip: IpAddr) -> Self {
        let ip = carried(ip);
        if is_metadata(ip, false) || ip.is_multicast() || ip.is_unspecified() {
            return Self::Nowhere;
        }
        if ip.is_loopback() {
            return Self::Loopback;
        }
        match ip {
            IpAddr::V4(v4) => match v4.octets() {
                [0 | 240.., ..] => Self::Nowhere,
                // Shared with a provider's other customers, and for
                // protocols, documentation and benchmarks.
                [100, 64..=127, ..] | [192, 0, 0 | 2, _] | [198, 18 | 19, ..] | [198, 51, 100, _] | [203, 0, 113, _] => {
                    Self::Private
                }
                _ if v4.is_private() => Self::Private,
                _ => Self::Public,
            },
            IpAddr::V6(v6) => match v6.segments() {
                [0xfc00..=0xfdff, ..] | [0x2001, 0xdb8, ..] => Self::Private,
                // Teredo carries an IPv4 address that is not shown.
                [0x2001, 0, ..] => Self::Nowhere,
                [0x2000..=0x3fff, ..] => Self::Public,
                _ => Self::Nowhere,
            },
        }
    }
}

/// Whether an address is a cloud's metadata service. All that is link-local
/// counts unless the operator said otherwise.
pub fn is_metadata(ip: IpAddr, may_be_link_local: bool) -> bool {
    let ip = carried(ip);
    let is_link_local = match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    METADATA.contains(&ip) || (is_link_local && !may_be_link_local)
}

/// Whether an address is one of this host's: then, and only then, a socket
/// can be bound to it.
fn is_here(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback() || ip.is_unspecified() || std::net::UdpSocket::bind((ip, 0)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str, usual: Scheme) -> Option<(Scheme, String, u16, String)> {
        Target::parse(text, usual).ok().map(|t| (t.scheme, t.host, t.port, t.base))
    }

    #[test]
    fn targets_are_read_whole_or_refused() {
        for (text, usual, scheme, host, port, base) in [
            ("http://app.local", Scheme::Http, Scheme::Http, "app.local", 80, ""),
            ("https://APP:8443/v1/", Scheme::Http, Scheme::Https, "app", 8443, "/v1"),
            ("h2c://10.0.0.1:50051", Scheme::Http, Scheme::H2c, "10.0.0.1", 50051, ""),
            ("http://[2001:db8::1]:8080", Scheme::Http, Scheme::Http, "2001:db8::1", 8080, ""),
            ("my_app:3000", Scheme::Http, Scheme::Http, "my_app", 3000, ""),
            ("mail:25", Scheme::Tcp, Scheme::Tcp, "mail", 25, ""),
            ("udp://10.0.0.1:53", Scheme::Udp, Scheme::Udp, "10.0.0.1", 53, ""),
        ] {
            assert_eq!(read(text, usual), Some((scheme, host.into(), port, base.into())), "{text}");
        }
        for (text, usual) in [
            ("", Scheme::Http),
            ("::not a url", Scheme::Http),
            ("file:///etc/passwd", Scheme::Http),
            ("http://", Scheme::Http),
            ("http://a:0", Scheme::Http),
            ("http://a:99999", Scheme::Http),
            ("http://a:+80", Scheme::Http),
            ("http://user:pass@a", Scheme::Http),
            ("http://a?x=1", Scheme::Http),
            ("http://a/x?y=1", Scheme::Http),
            ("http://a b", Scheme::Http),
            ("http://2130706433", Scheme::Http),
            ("http://0x7f.1", Scheme::Http),
            ("http://127.1", Scheme::Http),
            ("http://[::1", Scheme::Http),
            ("http://[::1]x", Scheme::Http),
            ("tcp://a:1", Scheme::Http),
            ("http://a:1", Scheme::Tcp),
            ("udp://a:1", Scheme::Tcp),
            ("mail", Scheme::Tcp),
            ("mail:25/x", Scheme::Tcp),
        ] {
            assert_eq!(read(text, usual), None, "{text}");
        }
    }

    #[test]
    fn an_address_leads_where_what_it_carries_leads() {
        for (at, reach) in [
            ("8.8.8.8", Reach::Public),
            ("2606:4700::1111", Reach::Public),
            ("64:ff9b::808:808", Reach::Public),
            ("10.1.2.3", Reach::Private),
            ("172.16.0.1", Reach::Private),
            ("192.168.1.1", Reach::Private),
            ("100.64.0.1", Reach::Private),
            ("198.18.0.1", Reach::Private),
            ("192.0.2.1", Reach::Private),
            ("fd12::1", Reach::Private),
            ("2001:db8::1", Reach::Private),
            ("::ffff:10.0.0.1", Reach::Private),
            ("64:ff9b::a00:1", Reach::Private),
            ("2002:a00:1::1", Reach::Private),
            ("127.9.9.9", Reach::Loopback),
            ("::1", Reach::Loopback),
            ("::ffff:127.0.0.1", Reach::Loopback),
            ("2002:7f00:1::1", Reach::Loopback),
            ("0.0.0.0", Reach::Nowhere),
            ("0.1.2.3", Reach::Nowhere),
            ("::", Reach::Nowhere),
            ("169.254.169.254", Reach::Nowhere),
            ("168.63.129.16", Reach::Nowhere),
            ("64:ff9b::a9fe:a9fe", Reach::Nowhere),
            ("2002:a9fe:a9fe::1", Reach::Nowhere),
            ("fd00:ec2::254", Reach::Nowhere),
            ("fe80::1", Reach::Nowhere),
            ("224.0.0.1", Reach::Nowhere),
            ("ff02::1", Reach::Nowhere),
            ("255.255.255.255", Reach::Nowhere),
            ("2001::1", Reach::Nowhere),
            ("64:ff9b:1::a00:1", Reach::Nowhere),
            ("::7f00:1", Reach::Nowhere),
        ] {
            assert_eq!(at.parse().ok().map(Reach::of), Some(reach), "{at}");
        }
    }

    #[test]
    fn no_backend_is_a_trusted_neighbour() {
        let refused = |text: &str| Target::parse(text, Scheme::Http).is_ok_and(|t| t.check(8080, false).is_err());
        for text in [
            "http://169.254.169.254",
            "http://169.254.1.1",
            "http://[::ffff:169.254.169.254]",
            "http://[64:ff9b::a9fe:a9fe]",
            "http://[fd00:ec2::254]",
            "http://[fe80::1]",
            "http://Metadata.Google.Internal.",
            "http://127.0.0.1:8080",
            "http://127.9.9.9:8080",
            "http://[::1]:8080",
            "http://0.0.0.0:8080",
            "http://localhost:8080",
        ] {
            assert!(refused(text), "{text}");
        }
        for text in ["http://10.0.0.1:8080", "http://127.0.0.1:8081", "h3://127.0.0.1:8080", "http://app:8080"] {
            assert!(!refused(text), "{text}");
        }
        assert!(Target::parse("http://169.254.1.1", Scheme::Http).is_ok_and(|t| t.check(8080, true).is_ok()));
        assert!(Target::parse("http://169.254.169.254", Scheme::Http).is_ok_and(|t| t.check(8080, true).is_err()));
    }
}
