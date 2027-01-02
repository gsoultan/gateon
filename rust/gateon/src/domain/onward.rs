// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where a request goes that should have come over TLS.

use super::target;

/// The port clients are sent on to, of those that speak TLS: the usual one,
/// or else the lowest, so that it does not change with the order they are in.
pub fn port(speaking_tls: impl Iterator<Item = u16>) -> Option<u16> {
    speaking_tls.min_by_key(|port| (*port != 443, *port))
}

/// The same address over TLS, on that port. None when the request does not
/// say where it went, or that is no host.
///
/// Who sends the request chooses the host, and sends nobody but themselves
/// on: a browser names the site it is at. The path is a path whatever came
/// for one, so it can add nothing to the host.
pub fn address(authority: &str, path: &str, query: Option<&str>, port: u16) -> Option<String> {
    let (host, _) = target::split(authority).filter(|(host, _)| !host.is_empty())?;
    let mut to = if host.contains(':') { format!("https://[{host}]") } else { format!("https://{host}") };
    if port != 443 {
        to.push_str(&format!(":{port}"));
    }
    to.push_str(if path.starts_with('/') { path } else { "/" });
    if let Some(query) = query {
        to.push('?');
        to.push_str(query);
    }
    Some(to)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_usual_port_goes_first_and_then_the_lowest() {
        for (ports, wanted) in [(&[][..], None), (&[8443, 443], Some(443)), (&[9443, 8443], Some(8443))] {
            assert_eq!(port(ports.iter().copied()), wanted);
        }
    }

    #[test]
    fn it_is_the_same_address_over_tls() {
        for (authority, path, query, port, wanted) in [
            ("a.example", "/a/b", Some("x=1"), 443, "https://a.example/a/b?x=1"),
            ("a.example:80", "/", None, 443, "https://a.example/"),
            ("a.example:80", "/s", Some("q=a%20b&r=2"), 8443, "https://a.example:8443/s?q=a%20b&r=2"),
            ("[::1]:80", "/p", None, 8443, "https://[::1]:8443/p"),
            ("a.example", "//b.example/p", None, 443, "https://a.example//b.example/p"),
            ("a.example", "b.example", None, 443, "https://a.example/"),
            ("a.example", "*", None, 443, "https://a.example/"),
        ] {
            assert_eq!(address(authority, path, query, port).as_deref(), Some(wanted));
        }
        for authority in ["", "a.example@b.example", "a.example/b", "a.example:x", ":80"] {
            assert_eq!(address(authority, "/", None, 443), None, "{authority}");
        }
    }
}
