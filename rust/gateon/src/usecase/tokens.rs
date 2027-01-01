// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The tokens programs read metrics with: made once, and good for nothing
//! else.

use aws_lc_rs::digest;
use beerus::{Code, Error, Result};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use gateon_proto::v1;

use super::control::Control;
use crate::data::{ApiToken, Tokens};
use crate::domain::audit::{now, written};
use crate::domain::fail::invalid;
use crate::domain::secret;

/// What every one begins with, so that a leaked one is recognized.
const PREFIX: &str = "gateon_tok_";
/// What there is to allow. Each of them only reads.
const SCOPES: [&str; 1] = ["metrics:read"];
const LONGEST_NAME: usize = 64;
const MOST_DAYS: i32 = 3_650;
const SECOND: i64 = 1_000_000;

fn shown(token: &ApiToken) -> v1::ApiToken {
    let time = |seconds: i64| if seconds == 0 { String::new() } else { written(seconds.saturating_mul(SECOND)) };
    v1::ApiToken {
        id: token.id.clone(),
        name: token.name.clone(),
        scopes: token.scopes.split(',').filter(|s| !s.is_empty()).map(str::to_owned).collect(),
        hint: token.hint.clone(),
        created_by: token.created_by.clone(),
        created_at: time(token.created_at),
        last_used_at: time(token.last_used_at),
        expires_at: time(token.expires_at),
    }
}

/// The token `asked` describes, and its secret.
fn make(asked: &v1::CreateApiTokenRequest, by: &str) -> Result<(ApiToken, String)> {
    let name = asked.name.trim();
    if name.is_empty() || name.len() > LONGEST_NAME || name.contains(char::is_control) {
        return Err(invalid(format!("a name of 1 to {LONGEST_NAME} characters is required")));
    }
    let mut scopes: Vec<&str> = asked.scopes.iter().map(|s| s.trim()).collect();
    scopes.sort_unstable();
    scopes.dedup();
    if scopes.is_empty() || !scopes.iter().all(|s| SCOPES.contains(s)) {
        return Err(invalid(format!("scopes must be one or more of {}", SCOPES.join(", "))));
    }
    if !(0..=MOST_DAYS).contains(&asked.ttl_days) {
        return Err(invalid(format!("ttl_days must be from 0, which is no end, to {MOST_DAYS}")));
    }
    let secret = format!("{PREFIX}{}", BASE64URL_NOPAD.encode(&secret::random::<32>()?));
    let created_at = now() / SECOND;
    let token = ApiToken {
        id: secret::identifier()?,
        name: name.to_owned(),
        token_hash: HEXLOWER.encode(digest::digest(&digest::SHA256, secret.as_bytes()).as_ref()),
        hint: format!("{}…", secret.chars().take(PREFIX.len() + 4).collect::<String>()),
        scopes: scopes.join(","),
        created_by: by.to_owned(),
        created_at,
        last_used_at: 0,
        expires_at: if asked.ttl_days == 0 { 0 } else { created_at + i64::from(asked.ttl_days) * 86_400 },
    };
    Ok((token, secret))
}

impl Control {
    fn tokens(&self) -> Result<Tokens> {
        self.database().map(Tokens::new)
    }

    /// Some of the tokens, newest first.
    ///
    /// # Errors
    /// When the database cannot be read.
    pub fn api_tokens(&self, asked: &v1::ListApiTokensRequest) -> Result<v1::ListApiTokensResponse> {
        let (page, size) = (u32::try_from(asked.page).unwrap_or(0), u32::try_from(asked.page_size).unwrap_or(0));
        let (found, total) = self.tokens()?.list(page, size)?;
        Ok(v1::ListApiTokensResponse {
            tokens: found.iter().map(shown).collect(),
            total_count: i32::try_from(total).unwrap_or(i32::MAX),
            page: asked.page,
            page_size: asked.page_size,
        })
    }

    /// Makes a token and tells its secret, once.
    ///
    /// # Errors
    /// [`Code::INVALID`] for what cannot be made, [`Code::CONFLICT`] when
    /// there are too many.
    pub fn make_api_token(&self, asked: &v1::CreateApiTokenRequest, by: &str) -> Result<v1::CreateApiTokenResponse> {
        let (mut token, secret) = make(asked, by)?;
        self.tokens()?.add(&mut token)?;
        Ok(v1::CreateApiTokenResponse { token: Some(shown(&token)), secret })
    }

    /// Removes a token, which ends it at once.
    ///
    /// # Errors
    /// [`Code::NOT_FOUND`].
    pub fn revoke_api_token(&self, id: &str) -> Result<()> {
        if self.tokens()?.delete(id)? { Ok(()) } else { Err(Error::new(Code::NOT_FOUND, "no such API token")) }
    }
}
