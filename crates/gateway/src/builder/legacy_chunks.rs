// Copyright 2026 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The RustFS-profile switches that decode aws-chunked framing under legacy RustFS's chunk and
//! trailer rules as far as this crate's residency bound allows (rustfs/gateway#1173).
//!
//! Responsible for: [`ServiceBuilder::read_aws_chunks_as_legacy_rustfs`],
//! [`ServiceBuilder::accept_an_empty_line_before_aws_chunk_trailers`],
//! [`ServiceBuilder::bound_aws_chunk_trailers_as_legacy_rustfs`],
//! [`ServiceBuilder::answer_aws_chunk_refusals_as_legacy_rustfs`] and [`ChunkReading`], the chunk
//! limits the pipeline hands every aws-chunked body it decodes.
//! NOT responsible for: the decoder (`rustfs-gateway-http`'s ingest), or the wire length a framed
//! upload may declare (`crate::gate::max_framed_upload_bytes`).
//! Upstream: `super::ServiceBuilder`. Downstream: `crate::service`, through
//! `super::view_policy::ViewPolicy`.
//!
//! # What legacy RustFS does
//!
//! Legacy RustFS decodes aws-chunked framing with no bound on how many chunks a body is cut into
//! or on how many bytes the framing spends, streams an unsigned chunk of any size, and holds a
//! signed chunk of up to 256 MiB until its signature verifies; its stack configuration leaves that
//! ceiling at the legacy stack's default (`rustfs/src/server/http.rs:166-173` on rustfs/rustfs
//! `3268c42e00`). Observed against a legacy RustFS build: a `PutObject` sent as one 8 MiB
//! `STREAMING-UNSIGNED-PAYLOAD-TRAILER` chunk is stored — the shape a client produces when it
//! streams a whole buffer as one chunk. The core refuses a chunk past 1 MiB, a body cut into more
//! than one chunk per KiB, and framing past 5% of the body.
//!
//! # What the RustFS profile keeps
//!
//! A signed chunk must be held whole until its signature verifies, so its size is what one
//! connection holds. The profile lifts that ceiling to the largest this crate allows,
//! [`ChunkLimits::HARD_MAX_CHUNK_SIZE`] (16 MiB), and no further: a signed chunk past it is still
//! refused, `400 InvalidChunkSizeError` (`400 EntityTooLarge` under
//! [`ServiceBuilder::answer_aws_chunk_refusals_as_legacy_rustfs`]), with nothing stored.
//! An unsigned chunk has no signature to verify, so the profile streams it as legacy RustFS does:
//! [`ChunkLimits::with_streamed_unsigned_chunks`] delivers its bytes as they arrive, with no
//! per-chunk size ceiling beyond the declared decoded length. The window still bounds resident bytes
//! because consumed data is compacted away before the next read.
//! The chunk count and the framing ratio are lifted entirely: each chunk carries at least one body
//! byte and a bounded size line, so the work a body can ask for stays linear in its length.
//!
//! # The empty line before a trailer section
//!
//! Legacy RustFS reads everything after the terminal chunk line to the end of the body as the
//! trailer section and skips every empty line in it (s3s `5761ddf`,
//! `crates/s3s/src/stream/aws_chunked_stream.rs:302-305` and `:425-446`: a zero-sized chunk
//! consumes no data CRLF, and the trailer reader drops empty lines), in both trailer modes. RustFS's
//! own suite signs its uploads as `0;chunk-signature=…\r\n\r\n` followed by the trailer fields,
//! which the core reads as an empty trailer section and refuses. The profile reads exactly one CRLF
//! there as part of the section ([`ChunkLimits::with_empty_line_before_trailers`]); a second one,
//! an empty line between fields, or a byte after the terminator stays refused, so the section's
//! end is still the first empty line after a field.
//!
//! # Trailer bounds and undeclared fields
//!
//! Legacy RustFS bounds a trailer section at 16 KiB, counting every byte after the terminal chunk
//! line, and at a hundred non-empty lines, the trailer signature included (s3s `5761ddf`,
//! `aws_chunked_stream.rs:46-54`, `:362-388` and `:448-452`); it reads any field name, keeps
//! repeats, and in signed framing covers every field but the signature with the trailer signature,
//! sorted by name (`:396-415`, `:480-498`). It then looks up only the checksum the head declared
//! (rustfs/rustfs `rustfs/src/app/trailer_adapter.rs:25-37`), so an undeclared field is never read
//! again. The core allows 1 KiB, two fields and the declared names only. The profile reads legacy
//! RustFS's bounds ([`ChunkLimits::with_trailer_bounds`]) and its undeclared fields
//! ([`ChunkLimits::with_undeclared_trailer_fields_discarded`]): bounded, signature-covered, then
//! dropped before the section reaches anything — handler, metadata or log. Stricter than legacy
//! RustFS, deliberately: the declared checksum and the trailer signature must still arrive exactly
//! once each, and an unsigned section may not carry a trailer signature at all.
//!
//! # The codes a malformed body is refused with
//!
//! Legacy RustFS reports every framing and trailer failure as `400 IncompleteBody`, and a chunk
//! past its ceiling or a size line past 1 KiB as `400 EntityTooLarge` (s3s `5761ddf`,
//! `aws_chunked_stream.rs:44-46` and `:141-152`; rustfs/rustfs `rustfs/src/error.rs:614-618`); it
//! never compares the decoded length with the wire length, so a body too short for its declared
//! length is refused by whatever its bytes break first. The core answers `400 InvalidRequest` or
//! `InvalidChunkSizeError`, refuses a size line past 256 bytes, and refuses the short body from the
//! head. The profile answers with legacy RustFS's codes, reads a size line up to 1 KiB, and leaves
//! the short body to the decoder ([`ChunkLimits::with_legacy_rustfs_refusals`]). The status, the
//! point of refusal and the connection verdict stay the decoder's; nothing is stored either way, and
//! the head's other contradictions keep their own codes. A missing trailer signature stays `403`
//! where legacy RustFS answers `400 IncompleteBody`: an unauthenticated section is not reworded as a
//! framing error.

use rustfs_gateway_http::ChunkLimits;

use super::ServiceBuilder;

/// Which chunk limits an aws-chunked body is decoded under: the core's, [`ChunkLimits::default`],
/// with each legacy RustFS reading a switch turned on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ChunkReading {
    /// [`ServiceBuilder::read_aws_chunks_as_legacy_rustfs`].
    pub(crate) legacy_chunks: bool,
    /// [`ServiceBuilder::accept_an_empty_line_before_aws_chunk_trailers`].
    pub(crate) empty_line_before_trailers: bool,
    /// [`ServiceBuilder::bound_aws_chunk_trailers_as_legacy_rustfs`].
    pub(crate) legacy_trailer_bounds: bool,
    /// [`ServiceBuilder::answer_aws_chunk_refusals_as_legacy_rustfs`].
    pub(crate) legacy_refusals: bool,
}

impl ChunkReading {
    /// The limits a body is decoded under.
    pub(crate) fn limits(self) -> ChunkLimits {
        let mut limits = ChunkLimits::default();
        if self.legacy_chunks {
            // Legacy-compat (rustfs/backlog#2684): legacy RustFS bounds neither the number of
            // chunks nor the bytes their framing spends, so a peer may cut a body into one-byte
            // chunks and make the decoder parse a size line per byte. Kept so the clients RustFS
            // serves today keep working (a stream of small writes becomes small chunks); the work
            // stays linear in the body. The intended future behaviour is the core's bounds.
            limits = limits
                .with_max_chunk_size(ChunkLimits::HARD_MAX_CHUNK_SIZE)
                .with_streamed_unsigned_chunks()
                .with_min_chunk_size_for_count(1)
                .with_overhead_ratio_floor_bytes(u64::MAX);
        }
        if self.empty_line_before_trailers {
            // Legacy-compat (rustfs/backlog#2684): legacy RustFS skips empty lines in a trailer
            // section, and RustFS's own signer writes one before the first field. Questionable
            // because the core reads that line as the section's end; kept, for exactly one CRLF,
            // so those uploads keep being stored. The intended future behaviour is the core's.
            limits = limits.with_empty_line_before_trailers();
        }
        if self.legacy_trailer_bounds {
            // Legacy-compat (rustfs/backlog#2684): legacy RustFS reads a trailer section of up to
            // 16 KiB and a hundred fields, any name repeated or not. Questionable because a section
            // sixteen times the core's is held per connection; kept so the clients RustFS serves
            // today keep working, with every undeclared field dropped once read. The intended
            // future behaviour is the core's bounds.
            limits = limits
                .with_trailer_bounds(ChunkLimits::HARD_MAX_TRAILER_SECTION_BYTES, ChunkLimits::HARD_MAX_TRAILER_FIELDS)
                .with_undeclared_trailer_fields_discarded();
        }
        if self.legacy_refusals {
            // Legacy-compat (rustfs/backlog#2684): legacy RustFS answers a malformed body
            // `IncompleteBody` or `EntityTooLarge` whatever broke, reads a size line up to 1 KiB,
            // and refuses a body too short for its declared length only once its bytes break.
            // Questionable because the codes no longer say which rule fired; kept so RustFS's
            // clients read the codes they read today. The intended future behaviour is the core's.
            limits = limits
                .with_legacy_rustfs_refusals()
                .with_max_chunk_meta_size(ChunkLimits::HARD_MAX_CHUNK_META_SIZE);
        }
        limits
    }
}

impl ServiceBuilder {
    /// Decodes aws-chunked framing under legacy RustFS's chunk rules as far as this crate's
    /// residency bound allows (rustfs/gateway#1173): a held chunk up to 16 MiB
    /// ([`ChunkLimits::HARD_MAX_CHUNK_SIZE`]) instead of 1 MiB, unsigned chunks streamed as their
    /// bytes arrive without a per-chunk size ceiling, and any number of chunks spending any share
    /// of the body on framing.
    ///
    /// Off by default: the core refuses a chunk past 1 MiB, more chunks than one per KiB of body,
    /// and framing past 5% of it ([`ChunkLimits::default`]). Every other framing rule is unchanged
    /// — the declared decoded length, chunk signatures, the terminal chunk, the trailer — and a
    /// signed chunk past 16 MiB is still refused before any of it is read.
    #[must_use]
    pub fn read_aws_chunks_as_legacy_rustfs(mut self) -> Self {
        self.view_policy.chunk_reading.legacy_chunks = true;
        self
    }

    /// Reads one CRLF between an aws-chunked body's terminal chunk line and its first trailer
    /// field as part of the trailer section, in both trailer modes, as legacy RustFS reads it.
    ///
    /// Off by default: the core reads that CRLF as the end of an empty trailer section, so the
    /// fields after it are bytes after the terminator and the upload is refused (`403` in signed
    /// framing, whose empty section lacks its signature). Exactly one is read: a second, or any byte
    /// after the section's terminator, is still refused, and a signed section's signature still
    /// covers every field after the line.
    #[must_use]
    pub fn accept_an_empty_line_before_aws_chunk_trailers(mut self) -> Self {
        self.view_policy.chunk_reading.empty_line_before_trailers = true;
        self
    }

    /// Reads an aws-chunked trailer section under legacy RustFS's bounds — 16 KiB with its final
    /// CRLF, a hundred fields with the trailer signature — and reads the fields the head did not
    /// declare instead of refusing them: each counts against both bounds, a signed section's
    /// signature covers it, and it is dropped before the section is handed on.
    ///
    /// Off by default: the core allows 1 KiB, two fields, and only the declared checksum and the
    /// trailer signature. Either way the declared checksum must arrive exactly once, and a section
    /// past the bounds is refused with nothing stored.
    #[must_use]
    pub fn bound_aws_chunk_trailers_as_legacy_rustfs(mut self) -> Self {
        self.view_policy.chunk_reading.legacy_trailer_bounds = true;
        self
    }

    /// Answers a malformed aws-chunked body as legacy RustFS does: every framing and trailer
    /// failure `400 IncompleteBody`, a chunk past its ceiling or a size line past 1 KiB `400
    /// EntityTooLarge`, a size line read up to 1 KiB, and a body too short for its declared decoded
    /// length refused by the decoder rather than from the head.
    ///
    /// Off by default: the core answers `400 InvalidRequest` or `InvalidChunkSizeError`, reads a
    /// size line up to 256 bytes, and refuses the short body before reading it. Either way the body
    /// is refused before its end and nothing is stored; a failed signature stays `403
    /// SignatureDoesNotMatch`.
    #[must_use]
    pub fn answer_aws_chunk_refusals_as_legacy_rustfs(mut self) -> Self {
        self.view_policy.chunk_reading.legacy_refusals = true;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY_CHUNKS: ChunkReading = ChunkReading {
        legacy_chunks: true,
        empty_line_before_trailers: false,
        legacy_trailer_bounds: false,
        legacy_refusals: false,
    };

    /// Positive — the profile's limits admit a 16 MiB held chunk, stream unsigned chunks, and lift
    /// the chunk count and framing share.
    #[test]
    fn the_profile_lifts_the_chunk_ceiling_count_and_ratio() {
        let limits = LEGACY_CHUNKS.limits();
        assert_eq!(limits.max_chunk_size(), ChunkLimits::HARD_MAX_CHUNK_SIZE);
        assert!(limits.streams_unsigned_chunks());
        assert_eq!(limits.max_chunk_count(10), 10 + limits.max_chunk_count(0), "one chunk per body byte");
        assert_eq!(limits.overhead_ratio_floor_bytes(), u64::MAX);
    }

    /// Negative — the default is the core's limits, and the profile keeps the meta-line ceiling.
    #[test]
    fn n_the_default_is_the_cores_limits_and_the_meta_line_is_kept() {
        assert_eq!(ChunkReading::default().limits(), ChunkLimits::default());
        assert!(!ChunkLimits::default().streams_unsigned_chunks());
        assert_eq!(LEGACY_CHUNKS.limits().max_chunk_meta_size(), ChunkLimits::default().max_chunk_meta_size());
    }

    /// Negative — nothing past the crate's hard ceiling is admitted for a held chunk, however the
    /// profile asks; only unsigned chunks are streamed past it.
    #[test]
    fn n_the_profile_stops_at_the_hard_chunk_ceiling() {
        assert!(LEGACY_CHUNKS.limits().max_chunk_size() <= ChunkLimits::HARD_MAX_CHUNK_SIZE);
        assert!(ChunkLimits::default().max_chunk_size() < LEGACY_CHUNKS.limits().max_chunk_size());
    }

    /// Positive — the empty-line switch reaches the limits, and only it.
    #[test]
    fn the_empty_line_switch_reaches_the_limits_alone() {
        let reading = ChunkReading {
            empty_line_before_trailers: true,
            ..ChunkReading::default()
        };
        assert!(reading.limits().accepts_empty_line_before_trailers());
        assert!(!reading.limits().streams_unsigned_chunks());
        assert_eq!(reading.limits().max_chunk_size(), ChunkLimits::default().max_chunk_size());
    }

    /// Negative — neither the default nor the chunk switch reads the empty line.
    #[test]
    fn n_no_other_reading_accepts_the_empty_line() {
        assert!(!ChunkReading::default().limits().accepts_empty_line_before_trailers());
        assert!(!LEGACY_CHUNKS.limits().accepts_empty_line_before_trailers());
    }

    /// Positive — the trailer-bound switch lifts both bounds to legacy RustFS's and drops undeclared
    /// fields, and nothing else.
    #[test]
    fn the_trailer_bound_switch_reaches_the_limits_alone() {
        let limits = ChunkReading {
            legacy_trailer_bounds: true,
            ..ChunkReading::default()
        }
        .limits();
        assert_eq!(limits.max_trailer_section_bytes(), 16 * 1024);
        assert_eq!(limits.max_trailer_fields(), 100);
        assert!(limits.discards_undeclared_trailer_fields());
        assert_eq!(limits.max_chunk_size(), ChunkLimits::default().max_chunk_size());
        assert!(!limits.accepts_empty_line_before_trailers());
    }

    /// Negative — no other reading moves the trailer bounds.
    #[test]
    fn n_no_other_reading_moves_the_trailer_bounds() {
        let other = ChunkReading {
            legacy_chunks: true,
            empty_line_before_trailers: true,
            legacy_trailer_bounds: false,
            legacy_refusals: true,
        }
        .limits();
        assert_eq!(other.max_trailer_section_bytes(), ChunkLimits::default().max_trailer_section_bytes());
        assert_eq!(other.max_trailer_fields(), ChunkLimits::default().max_trailer_fields());
        assert!(!other.discards_undeclared_trailer_fields());
    }

    /// Positive — the refusal switch answers as legacy RustFS and reads a 1 KiB size line, alone.
    #[test]
    fn the_refusal_switch_reaches_the_limits_alone() {
        let limits = ChunkReading {
            legacy_refusals: true,
            ..ChunkReading::default()
        }
        .limits();
        assert!(limits.answers_legacy_rustfs_refusals());
        assert_eq!(limits.max_chunk_meta_size(), 1024);
        assert_eq!(limits.max_chunk_size(), ChunkLimits::default().max_chunk_size());
        assert_eq!(limits.max_trailer_section_bytes(), ChunkLimits::default().max_trailer_section_bytes());
    }

    /// Negative — no other reading answers as legacy RustFS or lengthens the size line.
    #[test]
    fn n_no_other_reading_answers_as_legacy_rustfs() {
        let other = ChunkReading {
            legacy_chunks: true,
            empty_line_before_trailers: true,
            legacy_trailer_bounds: true,
            legacy_refusals: false,
        }
        .limits();
        assert!(!other.answers_legacy_rustfs_refusals());
        assert_eq!(other.max_chunk_meta_size(), ChunkLimits::default().max_chunk_meta_size());
    }
}
