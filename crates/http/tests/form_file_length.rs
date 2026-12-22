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

//! The file part's length a declared body length fixes, read as legacy RustFS reads it
//! (`FormReader::declared_file_length`, rustfs/gateway#1167).
//!
//! Responsible for: the declared length less every byte before the file and the closing
//! `\r\n--boundary--\r\n` — however the head was framed, after a preamble and padding — and `None`
//! wherever nothing fixes it: before the file part, under the gateway grammar or without a
//! declared length, and for a declared length too short to hold what was read.
//! NOT responsible for: the file reader refusing a body that does not then end so (`form_legacy_edges.rs`).
//! Upstream: `rustfs-gateway-http`'s form reader. Downstream: nothing.

use rustfs_gateway_http::{FormGrammar, FormLimits, FormReader, FormStep};

use crate::support::form::{LEGACY, content_type, field, file, form};

/// Pushes `body` in `frame`-byte frames until the file part, returning the reader there.
fn at_file(body: &[u8], grammar: FormGrammar, frame: usize) -> FormReader {
    at_file_with_limits(body, grammar, frame, FormLimits::default())
}

fn at_file_with_limits(body: &[u8], grammar: FormGrammar, frame: usize, limits: FormLimits) -> FormReader {
    let mut reader = FormReader::with_grammar(&content_type(), limits, grammar).expect("a form content type");
    for piece in body.chunks(frame.max(1)) {
        if let FormStep::FileReached { .. } = reader.push(piece).expect("a readable head") {
            return reader;
        }
    }
    panic!("the form never reached its file part");
}

// ── positive — the length a declared body fixes ─────────────────────────────────────────────

/// Positive — the declared length fixes the file's exactly, after a preamble and padding and in
/// every framing.
#[test]
fn the_declared_length_fixes_the_file_length() {
    for preamble in ["", "preamble\r\n", "x"] {
        let mut body = preamble.as_bytes().to_vec();
        body.extend(form(&[
            field("key", "k"),
            field("x-amz-meta-a", "b"),
            file("a.txt", "the file content"),
        ]));
        for frame in [1, 7, 64, body.len()] {
            let reader = at_file(&body, LEGACY, frame);
            assert_eq!(
                reader.declared_file_length(body.len() as u64),
                Some("the file content".len() as u64),
                "{preamble:?} in {frame}-byte frames"
            );
        }
    }
}

/// Positive — an empty file is length zero.
#[test]
fn an_empty_file_is_length_zero() {
    let body = form(&[field("key", "k"), file("a.txt", "")]);
    assert_eq!(at_file(&body, LEGACY, body.len()).declared_file_length(body.len() as u64), Some(0));
}

// ── negative — wherever nothing fixes it ─────────────────────────────────────────────────────

/// Negative — the gateway grammar, and the legacy one without a declared length, fix nothing.
#[test]
fn n_only_the_legacy_grammar_with_a_declared_length_fixes_one() {
    let body = form(&[field("key", "k"), file("a.txt", "content")]);
    for grammar in [FormGrammar::Gateway, FormGrammar::LegacyRustfs { declared_length: false }] {
        assert_eq!(
            at_file(&body, grammar, body.len()).declared_file_length(body.len() as u64),
            None,
            "{grammar:?}"
        );
    }
}

/// Negative — before the file part there is no file to measure.
#[test]
fn n_no_length_before_the_file_part() {
    let body = form(&[field("key", "k"), file("a.txt", "content")]);
    let mut reader = FormReader::with_grammar(&content_type(), FormLimits::default(), LEGACY).expect("a form content type");
    let head = &body[..10];
    assert_eq!(reader.push(head), Ok(FormStep::NeedMore));
    assert_eq!(reader.declared_file_length(body.len() as u64), None);
}

/// Negative — a declared length that cannot hold the head and the closing delimiter fixes nothing.
#[test]
fn n_a_declared_length_too_short_fixes_nothing() {
    let body = form(&[field("key", "k"), file("a.txt", "content")]);
    let reader = at_file(&body, LEGACY, body.len());
    let exact = reader.declared_file_length(body.len() as u64).expect("a fixed length");
    let shortest = body.len() as u64 - exact;
    assert_eq!(reader.declared_file_length(shortest), Some(0));
    assert_eq!(reader.declared_file_length(shortest - 1), None);
    assert_eq!(reader.declared_file_length(0), None);
}

/// A browser often sends some or all of the file in the frame ending the headers.
#[test]
fn file_bytes_stay_in_the_transport_frame_that_completed_the_headers() {
    let content = "p".repeat(16 * 1024);
    let body = form(&[field("key", "photo.jpg"), file("photo.jpg", &content)]);
    assert_file_stays_in_frame(&body, &content);

    // A field can span several read windows before the file header arrives.
    let long = field("x-amz-meta-notes", &"n".repeat(1536));
    let body = form(&[field("key", "photo.jpg"), long, file("photo.jpg", &content)]);
    assert_file_stays_in_frame(&body, &content);
}

fn assert_file_stays_in_frame(body: &[u8], content: &str) {
    let start = body.windows(16).position(|w| w == b"pppppppppppppppp").expect("file start");
    let total = body.len() as u64;
    let streamed = FormGrammar::LegacyRustfs { declared_length: false };
    for (grammar, limits) in [
        (FormGrammar::Gateway, FormLimits::default()),
        (LEGACY, FormLimits::default()),
        (streamed, FormLimits::default()),
        (LEGACY, FormLimits::legacy_rustfs()),
        (streamed, FormLimits::legacy_rustfs()),
    ] {
        let limits = limits.with_max_whole_stream_bytes(total);
        for split in 0..start {
            let mut head = FormReader::with_grammar(&content_type(), limits, grammar).expect("reader");
            assert_eq!(head.push(&body[..split]), Ok(FormStep::NeedMore));
            let expected = FormStep::FileReached { consumed: start - split };
            assert_eq!(head.push(&body[split..]), Ok(expected), "head split at {split}");
            assert_eq!(head.bytes_seen(), start as u64);
            let mut reader = head.into_file(content.len() as u64).expect("file");
            let mut output = Vec::new();
            reader
                .push(&body[start..], &mut |chunk: &[u8]| output.extend_from_slice(chunk))
                .expect("file bytes");
            assert_eq!(reader.bytes_seen(), total);
            assert_eq!(reader.finish(), Ok(content.len() as u64));
            assert_eq!(output, content.as_bytes());
        }
    }
}

#[test]
fn the_returned_file_tail_still_counts_against_the_whole_stream_limit() {
    let body = form(&[field("key", "k"), file("k", &"x".repeat(16 * 1024))]);
    for grammar in [FormGrammar::Gateway, LEGACY] {
        let limits = FormLimits::default().with_max_whole_stream_bytes(body.len() as u64 - 1);
        let mut head = FormReader::with_grammar(&content_type(), limits, grammar).expect("reader");
        let FormStep::FileReached { consumed } = head.push(&body).expect("head") else {
            panic!("the file header is complete");
        };
        let mut reader = head.into_file(u64::MAX).expect("file");
        let error = reader.push(&body[consumed..], &mut |_: &[u8]| {}).expect_err("one byte over");
        assert_eq!(error, rustfs_gateway_http::FormReject::WholeStreamTooLarge);
    }
}

#[test]
fn the_stream_ceiling_is_still_checked_before_the_short_prelude_is_returned() {
    let body = form(&[field("key", "k"), file("k", &"x".repeat(16 * 1024))]);
    for (grammar, limits) in [
        (FormGrammar::Gateway, FormLimits::default()),
        (LEGACY, FormLimits::default()),
        (LEGACY, FormLimits::legacy_rustfs()),
    ] {
        let limits = limits.with_max_whole_stream_bytes(2048);
        let mut reader = FormReader::with_grammar(&content_type(), limits, grammar).expect("reader");
        assert_eq!(reader.push(&body), Err(rustfs_gateway_http::FormReject::WholeStreamTooLarge));
    }
}

fn bounded_form(body: &[u8], frame: usize) -> Result<Vec<u8>, rustfs_gateway_http::FormReject> {
    let mut reader = FormReader::new(&content_type(), FormLimits::rustfs())?;
    let mut chunks = body.chunks(frame);
    let mut output = Vec::new();
    while let Some(piece) = chunks.next() {
        if let FormStep::FileReached { consumed } = reader.push(piece)? {
            let mut file = reader.into_file(u64::MAX)?;
            let mut sink = |data: &[u8]| output.extend_from_slice(data);
            file.push(&piece[consumed..], &mut sink)?;
            for piece in chunks {
                file.push(piece, &mut sink)?;
            }
            file.finish()?;
            return Ok(output);
        }
    }
    Err(reader.finish())
}

#[test]
fn decisions_the_whole_multipart_envelope_counts_once_across_frames() {
    use rustfs_gateway_http::FormReject;
    for content in ["", "x", &"x".repeat(32768)] {
        let wire = form(&[field("key", "k"), file("k", content)]);
        let overhead = wire.len() - content.len();
        for frame in [1, 7, 4096, usize::MAX] {
            for extra in [0, 1] {
                let mut body = wire.clone();
                body.extend(vec![b'z'; 20480 - overhead + extra]);
                let expected = if extra == 0 {
                    Ok(content.as_bytes().to_vec())
                } else {
                    Err(FormReject::PreludeTooLarge)
                };
                assert_eq!(bounded_form(&body, frame), expected);
            }
        }
    }
}

#[test]
fn decisions_form_budget_starts_before_authentication_and_excludes_the_file() {
    use rustfs_gateway_http::FormReject;
    let mut oversized = form(&[
        field("one", &"x".repeat(8000)),
        field("two", &"x".repeat(8000)),
        field("three", &"x".repeat(5000)),
        file("k", ""),
    ]);
    oversized.truncate(oversized.len() - 30);
    let mut reader = FormReader::new(&content_type(), FormLimits::rustfs()).expect("form");
    assert_eq!(reader.push(&oversized), Err(FormReject::PreludeTooLarge));
    let mut valid = b"bounded preamble\r\n".to_vec();
    valid.extend(form(&[field("key", "k"), file("k", "payload")]));
    for frame in [1, 8, usize::MAX] {
        assert_eq!(bounded_form(&valid, frame), Ok(b"payload".to_vec()));
        assert!(bounded_form(&form(&[file("one", "a"), file("two", "b")]), frame).is_err());
        assert!(bounded_form(&form(&[field("x-amz-meta-", ""), file("x", "x")]), frame).is_err());
    }
}

#[test]
fn decisions_disposition_parameters_are_not_split_inside_quotes() {
    use crate::support::form::part;
    for frame in [1, 16, usize::MAX] {
        let valid = form(&[part(
            r#"Content-Disposition: form-data; name="file"; extra=token; filename="C:\path\a;\"b.txt""#,
            "data",
        )]);
        let reader = at_file_with_limits(&valid, FormGrammar::Gateway, frame, FormLimits::rustfs());
        assert_eq!(reader.file_name(), Some(r#"C:\path\a;"b.txt"#));
        for bad in [
            r#"name="file"; name="x""#,
            r#"name="file"; word; filename="x""#,
            r#"name="file"; filename="a"b""#,
            r#"name="file"; =value"#,
        ] {
            let body = form(&[part(&format!("Content-Disposition: form-data; {bad}"), "data")]);
            assert!(bounded_form(&body, frame).is_err(), "{bad}");
        }
    }
}

#[test]
fn rustfs_rejects_malformed_content_type_parameters() {
    let parse = |content_type: &str| FormReader::new(content_type, FormLimits::rustfs());
    assert!(parse(r#"multipart/form-data ; boundary = "a b"; ext="ok;still quoted""#).is_ok());
    for header in [
        "multipart/form-data; stray; boundary=b",
        "multipart/form-data; bad name=x; boundary=b",
        "multipart/form-data; ext=; boundary=b",
        "multipart/form-data; boundary=a b",
        "multipart/form-data; boundary=b; boundary=b",
        r#"multipart/form-data; boundary="b ""#,
        r#"multipart/form-data; boundary="a@b""#,
    ] {
        assert!(
            matches!(parse(header), Err(rustfs_gateway_http::FormReject::MalformedContentType)),
            "{header}"
        );
    }
}
