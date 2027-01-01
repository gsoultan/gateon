// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where a backend's answer leaves for the client.

use kinetio_http::stream::ResponseWriter;
use kinetio_http::{HeaderList, StatusCode};

use super::draft::Draft;
use crate::usecase::{Gone, Sink};

/// An answer on its way to the client.
pub struct Outlet<'a> {
    draft: &'a Draft<'a>,
    writer: ResponseWriter,
    has_begun: bool,
}

impl<'a> Outlet<'a> {
    /// Answers the request of `draft`.
    pub fn of(draft: &'a Draft<'a>, writer: ResponseWriter) -> Self {
        Self { draft, writer, has_begun: false }
    }

    /// The answer is whole.
    pub fn finish(self, trailers: Option<HeaderList>) {
        self.writer.finish(trailers);
    }

    /// There will be no more. A client that has the beginning is told that
    /// it is not all; for one that has nothing, the writer comes back.
    pub fn give_up(self) -> Option<ResponseWriter> {
        if !self.has_begun {
            return Some(self.writer);
        }
        self.writer.abort();
        None
    }
}

impl Sink for Outlet<'_> {
    fn keeps(&self, name: &str) -> bool {
        self.draft.keeps(name)
    }

    fn begin(&mut self, status: StatusCode, mut headers: HeaderList, length: Option<u64>) {
        self.has_begun = true;
        self.draft.add_to(&mut headers);
        match length {
            Some(length) => self.writer.send_sized_head(status, headers, length),
            None => self.writer.send_head(status, headers),
        }
    }

    async fn write(&mut self, piece: &mut Vec<u8>) -> Result<(), Gone> {
        self.writer.write_vec(piece).await.map_err(|_| Gone)
    }
}
