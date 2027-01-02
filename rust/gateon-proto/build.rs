// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Generates the API types from the same `.proto` files the dashboard's
//! client is generated from, and those a Wardeon hub is asked with.

fn main() -> Result<(), kinetio_http_build::Error> {
    kinetio_http_build::Builder::new().include("../../proto").compile(&[
        "../../proto/gateon/v1/api.proto",
        "../../proto/wardeon/v1/ingest.proto",
        "../../proto/wardeon/v1/response.proto",
    ])
}
