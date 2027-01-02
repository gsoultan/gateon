// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! JSON Web Tokens: whether one is genuine and current.
//!
//! Which algorithms are taken is said by the key and never by the token: one
//! that is signed with a published key as if that were a secret is refused,
//! and so is one that is not signed at all.

use aws_lc_rs::hmac;
use aws_lc_rs::rsa::PublicKeyComponents;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ECDSA_P521_SHA512_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384,
    RSA_PSS_2048_8192_SHA512, RsaParameters, UnparsedPublicKey, VerificationAlgorithm,
};
use data_encoding::BASE64URL_NOPAD;
use kinetio_http::json::{Value, from_slice};

use super::claims::Claims;

/// Why a token is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flaw {
    /// It is no token.
    Malformed,
    /// It is not signed in a way the key is for.
    Algorithm,
    /// No key is known by the name it gives.
    Unknown,
    /// Nobody who has the key signed it.
    Signature,
    /// Its time is over.
    Expired,
    /// It does not say when its time is over.
    Endless,
    /// Its time has not come.
    Early,
}

impl std::fmt::Display for Flaw {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "invalid token: it is malformed",
            Self::Algorithm => "invalid token: it is not signed as it has to be",
            Self::Unknown => "invalid token: its key is not known",
            Self::Signature => "invalid token: its signature is wrong",
            Self::Expired => "token expired",
            Self::Endless => "invalid token: it has no expiry",
            Self::Early => "invalid token: it is not valid yet",
        })
    }
}

/// What tokens are checked with.
#[derive(Debug)]
pub enum Keys {
    /// A secret that whoever signs them has too.
    Secret(Vec<u8>),
    /// Keys that are published.
    Published(Vec<Key>),
}

/// A published key.
#[derive(Debug)]
pub struct Key {
    id: Option<String>,
    algorithm: Option<String>,
    kind: Kind,
}

#[derive(Debug)]
enum Kind {
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    Curve { name: &'static str, point: Vec<u8> },
    Edwards(Vec<u8>),
}

fn decoded(value: &Value, name: &str) -> Option<Vec<u8>> {
    BASE64URL_NOPAD.decode(value.get(name)?.as_str()?.trim_end_matches('=').as_bytes()).ok()
}

impl Key {
    fn read(key: &Value) -> Option<Self> {
        let text = |name: &str| key.get(name).and_then(Value::as_str);
        // One that is for encryption signs nothing.
        if text("use").is_some_and(|what| what != "sig") {
            return None;
        }
        let kind = match text("kty")? {
            "RSA" => Kind::Rsa { modulus: decoded(key, "n")?, exponent: decoded(key, "e")? },
            "EC" => {
                let (name, size) = match text("crv")? {
                    "P-256" => ("ES256", 32),
                    "P-384" => ("ES384", 48),
                    "P-521" => ("ES512", 66),
                    _ => return None,
                };
                let (x, y) = (decoded(key, "x")?, decoded(key, "y")?);
                (x.len() == size && y.len() == size).then_some(())?;
                Kind::Curve { name, point: [&[4], &x[..], &y].concat() }
            }
            "OKP" if text("crv")? == "Ed25519" => Kind::Edwards(decoded(key, "x")?),
            _ => return None,
        };
        Some(Self { id: text("kid").map(str::to_owned), algorithm: text("alg").map(str::to_owned), kind })
    }

    /// Whether it signed `message`; nothing when it is not for `algorithm`.
    fn is_signer(&self, algorithm: &str, message: &[u8], signature: &[u8]) -> Option<bool> {
        if self.algorithm.as_ref().is_some_and(|own| own != algorithm) {
            return None;
        }
        let plain = |with: &'static dyn VerificationAlgorithm, key: &[u8]| {
            UnparsedPublicKey::new(with, key).verify(message, signature).is_ok()
        };
        Some(match (&self.kind, algorithm) {
            (Kind::Curve { name, point }, _) if *name == algorithm => match algorithm {
                "ES256" => plain(&ECDSA_P256_SHA256_FIXED, point),
                "ES384" => plain(&ECDSA_P384_SHA384_FIXED, point),
                _ => plain(&ECDSA_P521_SHA512_FIXED, point),
            },
            (Kind::Edwards(key), "EdDSA") => plain(&ED25519, key),
            (Kind::Rsa { modulus, exponent }, _) => {
                let with: &RsaParameters = match algorithm {
                    "RS256" => &RSA_PKCS1_2048_8192_SHA256,
                    "RS384" => &RSA_PKCS1_2048_8192_SHA384,
                    "RS512" => &RSA_PKCS1_2048_8192_SHA512,
                    "PS256" => &RSA_PSS_2048_8192_SHA256,
                    "PS384" => &RSA_PSS_2048_8192_SHA384,
                    "PS512" => &RSA_PSS_2048_8192_SHA512,
                    _ => return None,
                };
                PublicKeyComponents { n: modulus, e: exponent }.verify(with, message, signature).is_ok()
            }
            _ => return None,
        })
    }
}

impl Keys {
    /// The keys of a published set that can sign tokens; nothing when it is
    /// no set.
    pub fn published(set: &[u8]) -> Option<Self> {
        let set: Value = from_slice(set).ok()?;
        Some(Self::Published(set.get("keys")?.as_array()?.iter().filter_map(Key::read).collect()))
    }

    fn check(&self, head: &Value, message: &[u8], signature: &[u8]) -> Result<(), Flaw> {
        let algorithm = head.get("alg").and_then(Value::as_str).ok_or(Flaw::Malformed)?;
        // What has to be understood is not.
        if head.get("crit").is_some() {
            return Err(Flaw::Malformed);
        }
        let keys = match self {
            Self::Secret(secret) => {
                let with = match algorithm {
                    "HS256" => hmac::HMAC_SHA256,
                    "HS384" => hmac::HMAC_SHA384,
                    "HS512" => hmac::HMAC_SHA512,
                    _ => return Err(Flaw::Algorithm),
                };
                return hmac::verify(&hmac::Key::new(with, secret), message, signature).map_err(|_| Flaw::Signature);
            }
            Self::Published(keys) => keys,
        };
        if algorithm == "none" || algorithm.starts_with("HS") {
            return Err(Flaw::Algorithm);
        }
        let name = head.get("kid").and_then(Value::as_str);
        let mut named = keys.iter().filter(|key| name.is_none() || key.id.is_none() || key.id.as_deref() == name).peekable();
        named.peek().ok_or(Flaw::Unknown)?;
        let mut worst = Flaw::Algorithm;
        for key in named {
            match key.is_signer(algorithm, message, signature) {
                Some(true) => return Ok(()),
                Some(false) => worst = Flaw::Signature,
                None => {}
            }
        }
        Err(worst)
    }

    /// What a token says, when it is genuine at `now`, in seconds since 1970.
    ///
    /// # Errors
    /// Why it is not taken.
    pub fn read(&self, token: &str, now: i64) -> Result<Claims, Flaw> {
        let (message, signature) = token.rsplit_once('.').ok_or(Flaw::Malformed)?;
        let (head, body) = message.split_once('.').ok_or(Flaw::Malformed)?;
        let part = |text: &str| BASE64URL_NOPAD.decode(text.as_bytes()).map_err(|_| Flaw::Malformed);
        let object = |text: &str| match from_slice::<Value>(&part(text)?) {
            Ok(value @ Value::Object(_)) => Ok(value),
            _ => Err(Flaw::Malformed),
        };
        self.check(&object(head)?, message.as_bytes(), &part(signature)?)?;
        let claims = object(body)?;
        let time = |name: &str| match claims.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Number(at)) => Ok(Some(at.as_f64())),
            Some(_) => Err(Flaw::Malformed),
        };
        let now = now as f64;
        if time("exp")?.ok_or(Flaw::Endless)? <= now {
            return Err(Flaw::Expired);
        }
        if time("nbf")?.is_some_and(|from| from > now) {
            return Err(Flaw::Early);
        }
        Ok(Claims::of(claims))
    }
}

#[cfg(test)]
pub mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    /// A token with these, signed with a secret.
    pub fn signed(secret: &[u8], head: &str, claims: &str) -> String {
        let message = [head, claims].map(|part| BASE64URL_NOPAD.encode(part.as_bytes())).join(".");
        let signature = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, secret), message.as_bytes());
        format!("{message}.{}", BASE64URL_NOPAD.encode(signature.as_ref()))
    }

    #[test]
    fn only_a_genuine_token_that_is_current_is_taken() {
        let (keys, hs) = (Keys::Secret(SECRET.into()), r#"{"alg":"HS256"}"#);
        let read =
            |head, claims| keys.read(&signed(SECRET, head, claims), 100).map(|claims| claims.text("sub").map(str::to_owned));
        assert_eq!(read(hs, r#"{"sub":"a","exp":101}"#), Ok(Some("a".into())));
        for (head, claims, flaw) in [
            (hs, r#"{"exp":100}"#, Flaw::Expired),
            (hs, r#"{"exp":-1e300}"#, Flaw::Expired),
            (hs, "{}", Flaw::Endless),
            (hs, r#"{"exp":"101"}"#, Flaw::Malformed),
            (hs, r#"{"exp":101,"nbf":100.5}"#, Flaw::Early),
            (hs, "[]", Flaw::Malformed),
            (r#"{"alg":"none"}"#, r#"{"exp":101}"#, Flaw::Algorithm),
            (r#"{"alg":"HS512"}"#, r#"{"exp":101}"#, Flaw::Signature),
            (r#"{"alg":"RS256"}"#, r#"{"exp":101}"#, Flaw::Algorithm),
            (r#"{"alg":"HS256","crit":["b64"]}"#, r#"{"exp":101}"#, Flaw::Malformed),
        ] {
            assert_eq!(read(head, claims), Err(flaw), "{head} {claims}");
        }
        let good = signed(SECRET, hs, r#"{"exp":101}"#);
        let (message, _) = good.rsplit_once('.').unwrap_or_default();
        for bad in ["", "a", "a.b", "a.b.c", &format!("{message}."), &format!("{good}.x"), &format!("x{good}")] {
            assert!(keys.read(bad, 100).is_err(), "{bad}");
        }
        assert_eq!(keys.read(&signed(b"another", hs, r#"{"exp":101}"#), 100), Err(Flaw::Signature));
    }

    #[test]
    fn a_published_key_is_no_secret() -> Result<(), Box<dyn std::error::Error>> {
        let random = SystemRandom::new();
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)?;
        let point = pair.public_key().as_ref();
        let [x, y] = [1..33, 33..65].map(|part| BASE64URL_NOPAD.encode(point.get(part).unwrap_or_default()));
        let set = |id: &str, what: &str| {
            format!(r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"{id}","use":"{what}","x":"{x}","y":"{y}"}},{{"kty":"?"}}]}}"#)
        };
        let message = [r#"{"alg":"ES256","kid":"1"}"#, r#"{"exp":101}"#].map(|p| BASE64URL_NOPAD.encode(p.as_bytes())).join(".");
        let token = format!("{message}.{}", BASE64URL_NOPAD.encode(pair.sign(&random, message.as_bytes())?.as_ref()));
        let read = |set: String, token: &str| Keys::published(set.as_bytes()).map(|keys| keys.read(token, 100).err());
        assert_eq!(read(set("1", "sig"), &token), Some(None));
        assert_eq!(read(set("2", "sig"), &token), Some(Some(Flaw::Unknown)));
        assert_eq!(read(set("1", "enc"), &token), Some(Some(Flaw::Unknown)));
        // Everybody has the key, so that anybody could have made this.
        let forged = signed(point, r#"{"alg":"HS256","kid":"1"}"#, r#"{"exp":101}"#);
        assert_eq!(read(set("1", "sig"), &forged), Some(Some(Flaw::Algorithm)));
        assert!(Keys::published(b"{}").is_none() && Keys::published(b"[").is_none());
        Ok(())
    }
}
