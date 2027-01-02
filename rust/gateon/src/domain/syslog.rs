// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Messages to another host's log, as RFC 5424 has them.

use beerus::Result;

use super::fail::invalid;

/// "Log audit", at the level of a notice: 13 * 8 + 5.
const PRIORITY: u8 = 109;
/// The longest name of a host in a message.
const LONGEST: usize = 255;

/// How messages get there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// TCP inside TLS.
    Tls,
    /// TCP.
    Tcp,
    /// UDP, where nobody learns of a message that is lost.
    Udp,
}

/// Who takes messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receiver {
    /// How they get there.
    pub way: Way,
    /// Its name or address.
    pub host: String,
    /// Its port.
    pub port: u16,
}

impl Receiver {
    /// Reads `tls://host:port`, `tcp://host:port` or `udp://host:port`.
    ///
    /// # Errors
    /// When it is none.
    pub fn parse(text: &str) -> Result<Self> {
        let read = || {
            let (scheme, rest) = text.split_once("://")?;
            let way = match scheme {
                "tls" => Way::Tls,
                "tcp" => Way::Tcp,
                "udp" => Way::Udp,
                _ => return None,
            };
            let (host, port) = rest.strip_suffix('/').unwrap_or(rest).rsplit_once(':')?;
            let port = port.parse().ok().filter(|port| *port > 0)?;
            let inner = host.strip_prefix('[').and_then(|host| host.strip_suffix(']'));
            let is_host = match inner {
                Some(inner) => inner.parse::<std::net::Ipv6Addr>().is_ok(),
                None => !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || "-._".contains(c)),
            };
            is_host.then(|| Self { way, host: inner.unwrap_or(host).to_owned(), port })
        };
        read().ok_or_else(|| {
            invalid(format!("{text:?} is no receiver such as tls://logs.example.com:6514; udp and tcp are the others"))
        })
    }
}

/// A host's name as a message can have it.
pub fn host(name: &str) -> String {
    let name: String = name.chars().filter(char::is_ascii_graphic).take(LONGEST).collect();
    if name.is_empty() { "-".to_owned() } else { name }
}

/// What a message of `host` begins with, which says when what it tells of
/// was.
pub fn heading(host: &str, when: &str) -> String {
    format!("<{PRIORITY}>1 {when} {host} gateon - audit - ")
}

/// A message as it goes to `way`. On a connection its length is in front: it
/// may have a line's end in it.
pub fn framed(way: Way, message: &str) -> Vec<u8> {
    match way {
        Way::Udp => message.as_bytes().to_vec(),
        Way::Tls | Way::Tcp => format!("{} {message}", message.len()).into_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receiver_is_read_whole_or_not_at_all() {
        for (text, way, host, port) in [
            ("tls://logs.example.com:6514", Way::Tls, "logs.example.com", 6514),
            ("tcp://10.0.0.1:514/", Way::Tcp, "10.0.0.1", 514),
            ("udp://[2001:db8::1]:514", Way::Udp, "2001:db8::1", 514),
        ] {
            assert_eq!(Receiver::parse(text).ok(), Some(Receiver { way, host: host.to_owned(), port }), "{text}");
        }
        for text in [
            "logs.example.com:514",
            "http://logs:514",
            "tcp://logs",
            "tcp://:514",
            "tcp://logs:0",
            "tcp://logs:70000",
            "tcp://logs:514/path",
            "tcp://me@logs:514",
            "tcp://2001:db8::1:514",
            "tcp://[logs]:514",
        ] {
            assert!(Receiver::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_message_has_its_length_in_front_where_it_may_have_lines() {
        let message = heading(&host("gw 1\n\u{e9}"), "2027-01-01T00:00:00Z") + "a\nb";
        assert_eq!(message, "<109>1 2027-01-01T00:00:00Z gw1 gateon - audit - a\nb");
        assert_eq!(framed(Way::Udp, &message), message.as_bytes());
        assert_eq!(framed(Way::Tls, "\u{e9}a"), "3 \u{e9}a".as_bytes());
        assert_eq!((host(" "), host(&"a".repeat(300)).len()), ("-".to_owned(), 255));
    }
}
