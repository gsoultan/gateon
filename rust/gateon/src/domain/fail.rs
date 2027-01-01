// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The refusals callers tell apart, as error codes beside beerus's own.

use std::sync::LazyLock;

use beerus::{Code, Error};

/// The account is locked after failed attempts, or under attack.
pub static LOCKED: LazyLock<Code> = LazyLock::new(|| Code::new("account_locked"));
/// An administrator disabled the account.
pub static DISABLED: LazyLock<Code> = LazyLock::new(|| Code::new("account_disabled"));
/// Every password-hash slot is taken; try again in a second.
pub static BUSY: LazyLock<Code> = LazyLock::new(|| Code::new("sign_in_busy"));
/// The proof of the password step is missing, expired or stale.
pub static CHALLENGE: LazyLock<Code> = LazyLock::new(|| Code::new("two_factor_challenge_invalid"));
/// The stored second factor was written under another session key.
pub static UNREADABLE: LazyLock<Code> = LazyLock::new(|| Code::new("second_factor_unreadable"));
/// This address has sent too much.
pub static RATE: LazyLock<Code> = LazyLock::new(|| Code::new("rate_limited"));
/// The body is of a kind no operation reads.
pub static MEDIA: LazyLock<Code> = LazyLock::new(|| Code::new("unsupported_media_type"));
/// The body is larger than any operation needs.
pub static TOO_LARGE: LazyLock<Code> = LazyLock::new(|| Code::new("too_large"));
/// The gateway has its first administrator.
pub static SET_UP: LazyLock<Code> = LazyLock::new(|| Code::new("setup_completed"));
/// Entries of the audit trail are not signed, so there is no chain.
pub static UNSIGNED: LazyLock<Code> = LazyLock::new(|| Code::new("audit_unsigned"));
/// The gateway has to be set up otherwise for this.
pub static NOT_READY: LazyLock<Code> = LazyLock::new(|| Code::new("failed_precondition"));
/// The role of the caller does not allow it.
pub static ROLE: LazyLock<Code> = LazyLock::new(|| Code::new("insufficient_role"));

/// See [`UNSIGNED`].
pub fn unsigned() -> Error {
    Error::new(*UNSIGNED, "audit entries are not signed, so there is no chain to check; turn on audit.sign_entries")
}

/// A wrong password, or no such account. One answer for both.
pub fn credentials() -> Error {
    Error::new(Code::UNAUTHORIZED, "invalid credentials")
}

/// See [`LOCKED`].
pub fn locked() -> Error {
    Error::new(*LOCKED, "account locked due to multiple failed attempts; please try again later")
}

/// See [`DISABLED`].
pub fn disabled() -> Error {
    Error::new(*DISABLED, "account is disabled; contact an administrator")
}

/// See [`BUSY`].
pub fn busy() -> Error {
    Error::new(*BUSY, "too many sign-ins are being checked at once; try again in a moment")
}

/// See [`CHALLENGE`].
pub fn challenge() -> Error {
    Error::new(*CHALLENGE, "the sign-in step has expired or is not valid; sign in again")
}

/// A code that is wrong, or was used before.
pub fn code() -> Error {
    Error::new(Code::UNAUTHORIZED, "invalid two-factor authentication code")
}

/// A session that has ended, or never was one.
pub fn session() -> Error {
    Error::new(Code::UNAUTHORIZED, "invalid or expired token")
}

/// The role may not do this.
pub fn forbidden() -> Error {
    Error::new(*ROLE, "insufficient permissions")
}

/// A request that cannot be carried out as written.
pub fn invalid(message: impl Into<String>) -> Error {
    Error::new(Code::INVALID, message)
}
