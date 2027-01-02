// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Gateon's API types, generated from `proto/gateon/v1`, and the JSON the
//! dashboard reads.

pub mod json;

/// What the `.proto` files declare.
#[allow(missing_docs, dead_code, clippy::all, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::too_many_lines)]
mod generated {
    kinetio_http::include_protos!();
}

/// What a collector of traces is sent, from `proto/gateon/otlp/v1` here.
pub use generated::gateon::otlp::v1 as otlp;
pub use generated::gateon::v1;
/// What a Wardeon hub is asked, from `proto/wardeon/v1`.
pub use generated::wardeon::v1 as wardeon;

/// The `.proto` files in compiled form.
pub use generated::FILE_DESCRIPTOR_SET;
