// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Session tokens, and the proof of the password step: PASETO v4.local.

use std::time::Duration;

use beerus::{Error, Result};
use kinetio_http::json::{Value, from_slice};
use pasetors::Local;
use pasetors::claims::{Claims, ClaimsValidationRules};
use pasetors::keys::SymmetricKey;
use pasetors::token::UntrustedToken;
use pasetors::version4::{LocalToken, V4};

use super::{fail, secret};

/// How long a session lasts.
pub const SESSION: Duration = Duration::from_secs(8 * 60 * 60);
const CHALLENGE: Duration = Duration::from_secs(5 * 60);

/// Bound into a challenge's authentication, so that one is never taken for a
/// session, nor a session for one.
const CHALLENGE_CONTEXT: &[u8] = b"gateon/v1/2fa-challenge";

/// Who a session belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// The account.
    pub id: String,
    /// Its name.
    pub username: String,
    /// What it may do.
    pub role: String,
    /// The state of the account when it signed in: a session ends when that
    /// changes.
    pub binding: String,
}

/// The password step, passed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Challenge {
    /// The account.
    pub id: String,
    /// As [`Session::binding`].
    pub binding: String,
    /// The factor that replaces the account's own once a code from it is
    /// seen, sealed, and the hashes of its recovery codes.
    pub replacement: Option<(String, String)>,
}

/// The key that signs tokens.
pub struct Signer(SymmetricKey<V4>);

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Signer(..)")
    }
}

fn unsigned(e: pasetors::errors::Error) -> Error {
    Error::internal_msg("a token could not be issued").with_cause(e)
}

impl Signer {
    /// A signer with `key`.
    ///
    /// # Errors
    /// When the key does not fit.
    pub fn new(key: &[u8; 32]) -> Result<Self> {
        SymmetricKey::from(key).map(Self).map_err(unsigned)
    }

    fn issue(&self, life: Duration, id: &str, fields: &[(&str, &str)], context: &[u8]) -> Result<String> {
        let mut claims = Claims::new_expires_in(&life).map_err(unsigned)?;
        claims.subject(id).map_err(unsigned)?;
        for (name, value) in fields {
            claims.add_additional(name, *value).map_err(unsigned)?;
        }
        LocalToken::encrypt(&self.0, &claims.to_string().map_err(unsigned)?, None, Some(context)).map_err(unsigned)
    }

    /// The claims of a token that is genuine and current.
    fn read(&self, token: &str, context: &[u8]) -> Option<Claims> {
        let token = UntrustedToken::<Local, V4>::try_from(token).ok()?;
        let token = LocalToken::decrypt(&self.0, &token, None, Some(context)).ok()?;
        let claims = Claims::from_string(token.payload()).ok()?;
        ClaimsValidationRules::new().validate_claims(&claims).ok()?;
        Some(claims)
    }

    /// What a token says that anybody with the key has issued.
    pub fn claims(&self, token: &str) -> Option<Value> {
        from_slice(self.read(token, b"")?.to_string().ok()?.as_bytes()).ok()
    }

    /// A session's token.
    ///
    /// # Errors
    /// When it cannot be encrypted.
    pub fn session(&self, session: &Session) -> Result<String> {
        let fields = [("username", session.username.as_str()), ("role", &session.role), ("sb", &session.binding)];
        self.issue(SESSION, &session.id, &fields, b"")
    }

    /// Whose session a token is.
    pub fn read_session(&self, token: &str) -> Option<Session> {
        let claims = self.read(token, b"")?;
        Some(Session {
            id: text(&claims, "sub")?,
            username: text(&claims, "username")?,
            role: text(&claims, "role")?,
            binding: text(&claims, "sb")?,
        })
    }

    /// The proof that an account's password was given.
    ///
    /// # Errors
    /// When it cannot be encrypted.
    pub fn challenge(&self, challenge: &Challenge) -> Result<String> {
        let mut fields = vec![("sb", challenge.binding.as_str())];
        if let Some((secret, codes)) = &challenge.replacement {
            fields.extend([("factor", secret.as_str()), ("codes", codes.as_str())]);
        }
        self.issue(CHALLENGE, &challenge.id, &fields, CHALLENGE_CONTEXT)
    }

    /// The challenge `token` is, when it is for the account `id`.
    ///
    /// # Errors
    /// [`fail::challenge`].
    pub fn read_challenge(&self, token: &str, id: &str) -> Result<Challenge> {
        let claims = self.read(token, CHALLENGE_CONTEXT).ok_or_else(fail::challenge)?;
        let (Some(subject), Some(binding)) = (text(&claims, "sub"), text(&claims, "sb")) else { return Err(fail::challenge()) };
        if !secret::is_same(&subject, id) {
            return Err(fail::challenge());
        }
        Ok(Challenge { id: subject, binding, replacement: text(&claims, "factor").zip(text(&claims, "codes")) })
    }
}

fn text(claims: &Claims, name: &str) -> Option<String> {
    claims.get_claim(name)?.as_str().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_and_a_challenge_are_not_each_other() -> Result<()> {
        let signer = Signer::new(&[7; 32])?;
        let session = Session { id: "1".into(), username: "root".into(), role: "admin".into(), binding: "b".into() };
        let token = signer.session(&session)?;
        assert_eq!(signer.read_session(&token), Some(session));
        assert!(signer.read_challenge(&token, "1").is_err());

        let challenge = Challenge { id: "1".into(), binding: "b".into(), replacement: Some(("s".into(), "c".into())) };
        let token = signer.challenge(&challenge)?;
        assert_eq!(signer.read_challenge(&token, "1")?, challenge);
        assert!(signer.read_challenge(&token, "2").is_err());
        assert_eq!(signer.read_session(&token), None);
        assert!(Signer::new(&[8; 32])?.read_challenge(&token, "1").is_err());
        Ok(())
    }

    #[test]
    fn an_expired_or_altered_token_is_refused() -> Result<()> {
        let signer = Signer::new(&[7; 32])?;
        let token = signer.issue(Duration::from_secs(0), "1", &[("username", "u"), ("role", "r"), ("sb", "b")], b"")?;
        assert_eq!(signer.read_session(&token), None);
        for token in ["", "v4.local.", "x", "v2.local.AAAA"] {
            assert_eq!(signer.read_session(token), None, "{token}");
        }
        Ok(())
    }
}
