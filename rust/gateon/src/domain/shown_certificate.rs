// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a backend is told of a client's certificate, in the form Envoy gave
//! `X-Forwarded-Client-Cert`.

use std::fmt::Write;

use x509_parser::asn1_rs::Any;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate, X509Name};
use x509_parser::x509::AttributeTypeAndValue;

use super::certificate::fingerprint;
use super::policy::Certificate;

/// What the parts of a name are called for short.
const SHORT: [(&str, &str); 9] = [
    ("2.5.4.3", "CN"),
    ("2.5.4.5", "SERIALNUMBER"),
    ("2.5.4.6", "C"),
    ("2.5.4.7", "L"),
    ("2.5.4.8", "ST"),
    ("2.5.4.9", "STREET"),
    ("2.5.4.10", "O"),
    ("2.5.4.11", "OU"),
    ("2.5.4.17", "POSTALCODE"),
];

/// The value of the header. A certificate that was not checked says what its
/// holder likes: then nothing it says is told, and only which one it is.
pub fn told(der: &[u8], is_checked: bool, wanted: &Certificate) -> Option<String> {
    let mut all = String::new();
    wanted.by.iter().for_each(|by| put(&mut all, "By", by, false));
    if wanted.has_hash {
        put(&mut all, "Hash", &fingerprint(der), false);
    }
    let read = X509Certificate::from_der(der).ok().filter(|_| is_checked).map(|(_, read)| read);
    if let Some(read) = &read {
        if wanted.has_subject {
            put(&mut all, "Subject", &subject(read.subject()), true);
        }
        let names = read.subject_alternative_name().ok().flatten();
        let names = || names.iter().flat_map(|names| &names.value.general_names);
        let uri = names().find_map(|name| if let GeneralName::URI(uri) = name { Some(*uri) } else { None });
        let host = names().find_map(|name| if let GeneralName::DNSName(host) = name { Some(*host) } else { None });
        uri.filter(|_| wanted.has_uri).into_iter().for_each(|uri| put(&mut all, "URI", uri, false));
        host.filter(|_| wanted.has_dns).into_iter().for_each(|host| put(&mut all, "DNS", host, false));
    }
    (!all.is_empty()).then_some(all)
}

/// Adds a pair. What its holder had written in a certificate cannot end it
/// and begin another.
fn put(all: &mut String, name: &str, value: &str, is_quoted: bool) {
    if !all.is_empty() {
        all.push(';');
    }
    all.push_str(name);
    all.push('=');
    if !is_quoted && !value.contains(|c: char| c.is_control() || !c.is_ascii() || ",;=\"\\ ".contains(c)) {
        return all.push_str(value);
    }
    all.push('"');
    for c in value.chars() {
        match c {
            '"' | '\\' => all.extend(['\\', c]),
            c if c.is_control() => {
                for b in c.encode_utf8(&mut [0; 4]).bytes() {
                    let _ = write!(all, "%{b:02X}");
                }
            }
            c => all.push(c),
        }
    }
    all.push('"');
}

/// A name in one line, the last part first (RFC 2253).
fn subject(name: &X509Name<'_>) -> String {
    let mut parts: Vec<String> = name.iter_rdn().map(|part| part.iter().map(attribute).collect::<Vec<_>>().join("+")).collect();
    parts.reverse();
    parts.join(",")
}

fn attribute(one: &AttributeTypeAndValue<'_>) -> String {
    let id = one.attr_type().to_id_string();
    match (SHORT.iter().find(|(of, _)| *of == id), one.as_str()) {
        (Some((_, short)), Ok(value)) => format!("{short}={}", escaped(value)),
        _ => format!("{id}=#{}", encoded(one.attr_value())),
    }
}

/// A value as it was written in the certificate, for it has no other form.
fn encoded(value: &Any<'_>) -> String {
    let tag = u8::try_from(value.tag().0).unwrap_or(0) | if value.header.is_constructed() { 0x20 } else { 0 };
    let length = value.data.len();
    let bytes = length.to_be_bytes();
    let bytes: Vec<u8> = bytes.into_iter().skip_while(|b| *b == 0).collect();
    let mut all = vec![tag];
    if length >= 0x80 {
        all.push(0x80 | bytes.len() as u8);
    }
    all.extend(if bytes.is_empty() { vec![0] } else { bytes });
    all.extend_from_slice(value.data);
    data_encoding::HEXLOWER.encode(&all)
}

fn escaped(value: &str) -> String {
    let last = value.chars().count().saturating_sub(1);
    let mut all = String::with_capacity(value.len());
    for (at, c) in value.chars().enumerate() {
        if ",+\"\\<>;".contains(c) || (at == 0 && c == '#') || ((at == 0 || at == last) && c == ' ') {
            all.push('\\');
        }
        all.push(c);
    }
    all
}

#[cfg(test)]
mod tests {
    use beerus::{Error, Result};
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};

    use super::*;

    const ALL: Certificate = Certificate { by: None, has_hash: true, has_subject: true, has_uri: true, has_dns: true };

    fn certificate(names: &[(DnType, &str)], others: Vec<SanType>) -> Result<Vec<u8>> {
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        names.iter().for_each(|(kind, value)| params.distinguished_name.push(kind.clone(), *value));
        params.subject_alt_names = others;
        let key = KeyPair::generate().map_err(Error::internal)?;
        Ok(params.self_signed(&key).map_err(Error::internal)?.der().to_vec())
    }

    #[test]
    fn a_certificate_says_who_it_is_and_nothing_more() -> Result<()> {
        let names = [
            (DnType::CountryName, "ID"),
            (DnType::OrganizationName, "a, b + \"c\""),
            (DnType::CommonName, " ann; "),
            (DnType::CustomDnType(vec![1, 2, 3]), "x"),
        ];
        let uri = SanType::URI("spiffe://a;Hash=x".try_into().map_err(Error::internal)?);
        let host = |name: &str| name.try_into().map(SanType::DnsName).map_err(Error::internal);
        let der = certificate(&names, vec![host("a.example")?, uri, host("b.example")?])?;
        let hash = fingerprint(&der);
        let subject = r#"1.2.3=#0c0178,CN=\\ ann\\;\\ ,O=a\\, b \\+ \\\"c\\\",C=ID"#;
        let whole = format!("Hash={hash};Subject=\"{subject}\";URI=\"spiffe://a;Hash=x\";DNS=a.example");
        assert_eq!(told(&der, true, &ALL).as_deref(), Some(whole.as_str()));
        // One that nobody checked could say all that as well.
        let named = Certificate { by: Some("spiffe://gate".into()), ..ALL };
        assert_eq!(told(&der, false, &named), Some(format!("By=spiffe://gate;Hash={hash}")));
        assert_eq!(told(&der, false, &Certificate { has_hash: false, ..ALL }), None);
        Ok(())
    }

    #[test]
    fn what_no_header_can_have_is_written_otherwise() {
        let mut all = String::new();
        put(&mut all, "A", "a\r\nX: 1\u{85}", false);
        put(&mut all, "B", "\\", false);
        assert_eq!(all, "A=\"a%0D%0AX: 1%C2%85\";B=\"\\\\\"");
        assert_eq!((escaped("#a #"), escaped(" ")), ("\\#a #".into(), "\\ ".into()));
    }
}
