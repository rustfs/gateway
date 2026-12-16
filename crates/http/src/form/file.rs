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

//! The file part, read under a ceiling that was named before it started.
//!
//! Responsible for: emitting file content to a sink, stopping at the byte that crosses the
//! ceiling, finding the closing delimiter, refusing a part that arrives after the file, and —
//! under [`FormGrammar::LegacyRustfs`] — refusing whatever follows the closing delimiter except the
//! padding and CRLF that may end the body.
//! NOT responsible for: choosing the ceiling — that is the caller's, at
//! [`crate::FormReader::into_file`]; storing the bytes; or hashing them.
//! Upstream: the form reader, which is the only thing that can construct this type. Downstream:
//! whatever the caller's sink writes to.

use super::{FormGrammar, FormReject};
use memchr::memmem::Finder;

/// What one [`FileReader::push`] achieved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileStep {
    /// Everything offered was consumed and the file part has not ended.
    NeedMore,
    /// The file part and the closing delimiter have both been read.
    Complete {
        /// How many bytes the file part carried.
        file_bytes: u64,
    },
}

/// Where file bytes go as they are read.
///
/// A sink rather than a returned buffer: the reader hands over subslices of the caller's own
/// memory and never accumulates, which is what makes its resident cost independent of the upload.
pub trait FileSink {
    /// Accepts one run of file content.
    fn accept(&mut self, bytes: &[u8]);
}

impl<F: FnMut(&[u8])> FileSink for F {
    fn accept(&mut self, bytes: &[u8]) {
        self(bytes);
    }
}

/// What the reader is looking for after the content ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tail {
    /// File content, up to `\r\n--boundary`.
    Content,
    /// The two bytes that say whether the form ends here or another part follows.
    Marker,
    /// Both have been read.
    Done,
    /// Legacy grammar: `--` has closed the form; padding may follow, then the CRLF.
    Closing,
    /// Legacy grammar: the CR of the final CRLF has been read.
    ClosingLf,
    /// Legacy grammar: the final CRLF has been read. Only the end of the body may follow, which
    /// [`FileReader::finish`] confirms.
    Closed,
}

/// Reads the file part, under a ceiling that was named before it existed.
///
/// The only way to obtain one is [`crate::FormReader::into_file`]. There is no `new`, no
/// `Default`, and no way to raise the ceiling once reading has begun.
/// `Debug` reports limits and progress without formatting boundary or file bytes.
pub struct FileReader {
    ceiling: u64,
    max_whole_stream_bytes: u64,
    /// `\r\n--boundary`, the sequence that ends the file part.
    closing: Finder<'static>,
    /// Bytes already read from the transport that belong to the file part or the delimiter.
    ///
    /// Bounded by the part-header budget on entry and by `closing.len() - 1` thereafter, so it is
    /// a function of the boundary length and never of the upload.
    carry: Vec<u8>,
    /// Reused across pushes so that resolving the carry costs no allocation per frame.
    scratch: Vec<u8>,
    file_bytes: u64,
    bytes_seen: u64,
    tail: Tail,
    grammar: FormGrammar,
}

impl core::fmt::Debug for FileReader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FileReader")
            .field("ceiling", &self.ceiling)
            .field("max_whole_stream_bytes", &self.max_whole_stream_bytes)
            .field("boundary_bytes", &self.closing.needle().len().saturating_sub(4))
            .field("carry_bytes", &self.carry.len())
            .field("scratch_bytes", &self.scratch.len())
            .field("file_bytes", &self.file_bytes)
            .field("bytes_seen", &self.bytes_seen)
            .field("tail", &self.tail)
            .field("grammar", &self.grammar)
            .finish()
    }
}

impl FileReader {
    /// Builds the reader. Crate-private: the ceiling has to come from `into_file`.
    pub(super) fn new(
        ceiling: u64,
        max_whole_stream_bytes: u64,
        closing: &[u8],
        carry: Vec<u8>,
        bytes_seen: u64,
        grammar: FormGrammar,
    ) -> Self {
        let scratch = Vec::with_capacity(carry.len().saturating_add(closing.len()).saturating_add(closing.len()));
        Self {
            ceiling,
            max_whole_stream_bytes,
            closing: Finder::new(closing).into_owned(),
            carry,
            scratch,
            file_bytes: 0,
            bytes_seen,
            tail: Tail::Content,
            grammar,
        }
    }

    /// The effective ceiling, already the smaller of the policy's and the deployment's.
    #[must_use]
    pub const fn ceiling(&self) -> u64 {
        self.ceiling
    }

    /// How many file bytes have been handed to the sink.
    #[must_use]
    pub const fn file_bytes(&self) -> u64 {
        self.file_bytes
    }

    /// How many form bytes have been read in total, the text fields included.
    #[must_use]
    pub const fn bytes_seen(&self) -> u64 {
        self.bytes_seen
    }

    /// Offers more of the body.
    ///
    /// # Errors
    ///
    /// * [`FormReject::FileTooLarge`] the moment the content passes the ceiling — the byte that
    ///   passes it never reaches the sink.
    /// * [`FormReject::FieldAfterFile`] when another part follows the file.
    /// * [`FormReject::WholeStreamTooLarge`], and [`FormReject::MalformedPart`] for a close that
    ///   is neither `--` nor `\r\n`.
    /// * Under [`FormGrammar::LegacyRustfs`], [`FormReject::ClosingNotLast`] for anything after the
    ///   closing `--` but padding and one CRLF. That grammar never answers
    ///   [`FileStep::Complete`] from here: the body is complete only when it has ended, which
    ///   [`FileReader::finish`] confirms.
    pub fn push(&mut self, input: &[u8], sink: &mut impl FileSink) -> Result<FileStep, FormReject> {
        self.bytes_seen = self.bytes_seen.saturating_add(input.len() as u64);
        if self.bytes_seen > self.max_whole_stream_bytes {
            return Err(FormReject::WholeStreamTooLarge);
        }
        let mut offset = 0usize;
        loop {
            match self.tail {
                Tail::Done => {
                    return Ok(FileStep::Complete {
                        file_bytes: self.file_bytes,
                    });
                }
                Tail::Marker => {
                    while self.carry.len() < 2 {
                        let Some(&byte) = input.get(offset) else { break };
                        self.carry.push(byte);
                        offset = offset.saturating_add(1);
                    }
                    if self.carry.len() < 2 {
                        return Ok(FileStep::NeedMore);
                    }
                    return match (self.carry.get(..2), self.grammar) {
                        (Some(b"--"), FormGrammar::Gateway) => {
                            self.tail = Tail::Done;
                            Ok(FileStep::Complete {
                                file_bytes: self.file_bytes,
                            })
                        }
                        (Some(b"--"), FormGrammar::LegacyRustfs { .. }) => {
                            // What followed `--` in the same frames is the start of the tail.
                            let carried = self.carry.split_off(2);
                            self.carry.clear();
                            self.tail = Tail::Closing;
                            self.read_closing(&carried)?;
                            self.read_closing(input.get(offset..).unwrap_or_default())?;
                            Ok(FileStep::NeedMore)
                        }
                        (Some(b"\r\n"), _) => Err(FormReject::FieldAfterFile),
                        _ => Err(FormReject::MalformedPart),
                    };
                }
                Tail::Closing | Tail::ClosingLf | Tail::Closed => {
                    self.read_closing(input.get(offset..).unwrap_or_default())?;
                    return Ok(FileStep::NeedMore);
                }
                Tail::Content => {
                    let rest = input.get(offset..).unwrap_or_default();
                    let consumed = self.scan_content(rest, sink)?;
                    offset = offset.saturating_add(consumed);
                    if self.tail == Tail::Content && consumed == 0 {
                        return Ok(FileStep::NeedMore);
                    }
                }
            }
        }
    }

    /// Ends the file part.
    ///
    /// # Errors
    ///
    /// [`FormReject::IncompleteStream`] when the body stopped before the closing delimiter. This
    /// is the answer a truncated upload gets, and it must never be the answer a complete upload
    /// gets because the transport happened to split it somewhere awkward — which is exactly what
    /// `c-lim-0007` measures.
    pub const fn finish(&self) -> Result<u64, FormReject> {
        match self.tail {
            Tail::Done | Tail::Closed => Ok(self.file_bytes),
            _ => Err(FormReject::IncompleteStream),
        }
    }

    /// Legacy grammar: reads the bytes after the closing `--`.
    ///
    /// Legacy-compat (rustfs/backlog#2684): the legacy stack refuses an epilogue after the closing
    /// delimiter, which RFC 2046 section 5.1.1 allows and tells a reader to ignore, and it refuses
    /// padding before the final CRLF only when the request declared its length (it derives the
    /// file's length from that and the padding then does not add up). The intended future
    /// behaviour is the gateway grammar's: ignore whatever follows the closing `--`.
    fn read_closing(&mut self, bytes: &[u8]) -> Result<(), FormReject> {
        let declared_length = matches!(self.grammar, FormGrammar::LegacyRustfs { declared_length: true });
        for &byte in bytes {
            self.tail = match (self.tail, byte) {
                (Tail::Closing, b' ' | b'\t') if !declared_length => Tail::Closing,
                (Tail::Closing, b'\r') => Tail::ClosingLf,
                (Tail::ClosingLf, b'\n') => Tail::Closed,
                _ => return Err(FormReject::ClosingNotLast),
            };
        }
        Ok(())
    }

    /// Emits as much of `input` as is certainly content, returning how much of it was consumed.
    ///
    /// The contract this upholds, and which [`FileReader::push`] relies on to terminate: when the
    /// tail is still `Content` on return, every byte of `input` was consumed.
    fn scan_content(&mut self, input: &[u8], sink: &mut impl FileSink) -> Result<usize, FormReject> {
        let closing = self.closing.needle().len();
        let hold = closing.saturating_sub(1);

        if !self.carry.is_empty() {
            if input.len() < hold {
                // Too little lookahead to decide where the carry ends. Absorb what there is, emit
                // the prefix no delimiter can reach back into, and wait. The carry cannot grow
                // past `hold` this way, so a peer sending one byte per frame does not accumulate.
                self.carry.extend_from_slice(input);
                let mut carry = core::mem::take(&mut self.carry);
                let outcome = self.closing.find(&carry);
                let split = match outcome {
                    Some(at) => at,
                    None => carry.len().saturating_sub(hold.min(carry.len())),
                };
                let emitted = self.emit_from(&carry, split, sink);
                let drop_to = match outcome {
                    Some(at) => at.saturating_add(closing).min(carry.len()),
                    None => split,
                };
                carry.drain(..drop_to);
                self.carry = carry;
                if outcome.is_some() {
                    self.tail = Tail::Marker;
                }
                emitted?;
                return Ok(input.len());
            }

            // Enough lookahead to decide every position inside the carry: a delimiter beginning at
            // carry index `p` needs at most `closing - 1` bytes beyond the carry to be recognised.
            let carried = self.carry.len();
            let mut scratch = core::mem::take(&mut self.scratch);
            scratch.clear();
            scratch.extend_from_slice(&self.carry);
            scratch.extend_from_slice(input.get(..hold).unwrap_or_default());
            if let Some(at) = self.closing.find(&scratch).filter(|at| *at < carried) {
                let emitted = self.emit_from(&scratch, at, sink);
                self.tail = Tail::Marker;
                self.carry.clear();
                self.carry
                    .extend_from_slice(scratch.get(at.saturating_add(closing)..).unwrap_or_default());
                self.scratch = scratch;
                emitted?;
                return Ok(hold);
            }
            self.scratch = scratch;
            // No delimiter begins inside the carry, so all of it is content. The borrowed bytes
            // were lookahead only: they stay in `input` and are scanned below.
            let carry = core::mem::take(&mut self.carry);
            let emitted = self.emit_from(&carry, carry.len(), sink);
            self.carry = carry;
            self.carry.clear();
            emitted?;
        }

        // A file can span thousands of frames. Reuse the same search plan
        // and skip the multi-byte search entirely for CR-free payloads.
        let first_cr = memchr::memchr(b'\r', input);
        let boundary = first_cr.and_then(|start| self.closing.find(input.get(start..)?).map(|at| start.saturating_add(at)));
        match boundary {
            Some(at) => {
                self.emit_from(input, at, sink)?;
                self.tail = Tail::Marker;
                Ok(at.saturating_add(closing))
            }
            None => {
                // Retain short fragments and keep the existing lookahead at
                // the policy ceiling. On a full frame, a split delimiter can
                // only start with a CR in the final closing.len() - 1 bytes.
                let split = input.len().saturating_sub(hold);
                let suffix = input.get(split..).unwrap_or_default();
                if input.len() >= closing
                    && input.len() as u64 <= self.ceiling.saturating_sub(self.file_bytes)
                    && (first_cr.is_none() || !self.has_delimiter_prefix(suffix))
                {
                    self.emit(input, sink)?;
                    return Ok(input.len());
                }
                let emitted = self.emit_from(input, split, sink);
                self.carry.extend_from_slice(suffix);
                emitted?;
                Ok(input.len())
            }
        }
    }

    // Both grammars exclude CR from the boundary itself. Only the last CR
    // can start a split delimiter, even if several records end in the frame.
    fn has_delimiter_prefix(&self, suffix: &[u8]) -> bool {
        memchr::memrchr(b'\r', suffix)
            .and_then(|at| suffix.get(at..))
            .is_some_and(|candidate| self.closing.needle().starts_with(candidate))
    }

    /// Emits `bytes[..end]`.
    fn emit_from(&mut self, bytes: &[u8], end: usize, sink: &mut impl FileSink) -> Result<(), FormReject> {
        self.emit(bytes.get(..end).unwrap_or_default(), sink)
    }

    /// Hands content to the sink, refusing the byte that would cross the ceiling.
    fn emit(&mut self, bytes: &[u8], sink: &mut impl FileSink) -> Result<(), FormReject> {
        if bytes.is_empty() {
            return Ok(());
        }
        let next = self.file_bytes.saturating_add(bytes.len() as u64);
        if next > self.ceiling {
            // Everything up to the ceiling is content the policy admitted; the byte after it is
            // the violation. Nothing past the ceiling reaches the sink.
            let room = usize::try_from(self.ceiling.saturating_sub(self.file_bytes))
                .unwrap_or(usize::MAX)
                .min(bytes.len());
            if room > 0 {
                sink.accept(bytes.get(..room).unwrap_or_default());
                self.file_bytes = self.file_bytes.saturating_add(room as u64);
            }
            return Err(FormReject::FileTooLarge);
        }
        sink.accept(bytes);
        self.file_bytes = next;
        Ok(())
    }
}
