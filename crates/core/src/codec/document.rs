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

//! How an XML request document is read: as a tree, or as legacy RustFS reads one.
//!
//! Responsible for: [`DocumentReading`], [`request_document`] — the one call every generated
//! decoder of an XML request body opens its document with — and the RustFS profile's scalar
//! reading, the grammar legacy RustFS reads each kind of member value with.
//! NOT responsible for: walking the document (`rustfs_gateway_xml::bound`), what a member means
//! (the generated decoders), or which deployment reads which way (the assembly).
//! Upstream: `rustfs-gateway-xml`, `rustfs-gateway-types`' scalars. Downstream: every generated
//! codec with an XML request document.
//!
//! # Why the RustFS profile reads a document differently at all
//!
//! Legacy RustFS refuses, with `MalformedXML`, request documents the tree reading accepts: an
//! element a nested structure does not declare, a second occurrence of a member that may appear
//! once, a boolean spelled `True`, an integer with leading white space. The tree reading skipped
//! the first and kept the first of the second, so a configuration legacy RustFS refuses was
//! written, and a client's second value was dropped without a word (rustfs/gateway#1078). It also
//! answered an unreadable value `InvalidArgument` where legacy RustFS answers `MalformedXML`, and
//! it read some values legacy RustFS reads differently (a CDATA section, a carriage return). A
//! RustFS deployment reads every request document through [`rustfs_gateway_xml::bound`] instead,
//! against the document's generated shape, so it refuses what legacy RustFS refuses, with its
//! code. The RustFS preset reads lifecycle scalars in full. Dropping CDATA from a prefix can
//! expand the rule to the whole bucket, and truncating a number can change its expiration time.

use rustfs_gateway_types::{ETag, ErrorCode, Timestamp, TimestampFormat};
use rustfs_gateway_xml::XmlNode;
use rustfs_gateway_xml::bound::{self, BoundRefusal, Document, Scalar, ScalarRefusal};

use crate::codec::error::CodecError;
use crate::codec::strict_date::strict_http_date;
use crate::codec::view::MetaView;

/// How a deployment reads an XML request document.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DocumentReading {
    /// As a tree: any well-formed document is read, and each decoder takes the members it knows —
    /// the first of a repeated one — and skips the rest. Every deployment's default.
    #[default]
    Tree,
    /// As legacy RustFS reads one: against the operation's shape, member by member, refusing what
    /// legacy RustFS refuses with its `MalformedXML`, and reading each value with its grammar. The
    /// RustFS profile (rustfs/gateway#1078).
    RustFs,
}

/// Per-operation differences from explicit legacy replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RustFsDocumentPolicy {
    Legacy,
    StrictRoot,
    Lifecycle,
}

impl MetaView<'_> {
    /// Keeps RustFS shape checks and reads lifecycle scalars in full, including CDATA.
    #[must_use]
    pub const fn with_rustfs_lifecycle_document(self) -> Self {
        let mut view = self.with_document_reading(DocumentReading::RustFs);
        view.rustfs_document_policy = RustFsDocumentPolicy::Lifecycle;
        view
    }

    /// Applies the RustFS shape and scalar checks, rejecting unknown root members as well.
    #[must_use]
    pub const fn with_strict_rustfs_document(self) -> Self {
        let mut view = self.with_document_reading(DocumentReading::RustFs);
        view.rustfs_document_policy = RustFsDocumentPolicy::StrictRoot;
        view
    }
}

/// The message every refused document carries: no part of the request is repeated back.
const NOT_THE_DOCUMENT: &str = "the request body is not the XML this operation accepts";

/// Opens an operation's XML request document the way the request's deployment reads one.
///
/// `document` is the operation's generated shape, read only by [`DocumentReading::RustFs`].
///
/// # Errors
///
/// `MalformedXML` for a document the reading refuses; under [`DocumentReading::RustFs`],
/// `MissingRequestBodyError` for an empty body the document calls missing, as legacy RustFS
/// answers one; `InvalidArgument` for an empty body the document calls absent, the answer of
/// legacy RustFS's handler for the one document that is (the object-lock configuration,
/// `rustfs/src/storage/ecfs.rs:1678` at rustfs/rustfs@e870a6d25); and `InvalidArgument` for a
/// value legacy RustFS reads but this gateway cannot
/// carry exactly, such as a date whose source offset the request cannot carry, an entity tag no
/// gateway tag can spell, or the empty wrapper of an optional list.
pub fn request_document(request: &MetaView<'_>, body: &[u8], document: &'static Document) -> Result<XmlNode, CodecError> {
    read_document(request, body, document, false)
}

/// Refuses an XML request body whose root element declares or uses an XML namespace.
///
/// Inspects only the document's root start tag through
/// [`rustfs_gateway_xml::root_declares_namespace`], so `xmlns=` text inside SQL expressions,
/// comments, CDATA sections, or descendant elements is never mistaken for a root namespace
/// declaration.
///
/// # Errors
///
/// [`CodecError::malformed_xml`] when the root element declares a namespace, carries a namespace
/// prefix, or fails XML prolog and root start-tag validation.
pub fn reject_qualified_root_namespace(request: &MetaView<'_>, body: &[u8]) -> Result<(), CodecError> {
    match rustfs_gateway_xml::root_declares_namespace(body, request.document_limits()) {
        Ok(false) => Ok(()),
        Ok(true) | Err(_) => Err(CodecError::malformed_xml("the request body has the wrong root namespace")),
    }
}

/// Count matching entries in a bounded prefix. The decoder still visits every element.
pub(crate) fn entry_capacity(children: &[XmlNode], name: &str) -> usize {
    children.iter().take(1024).filter(|child| child.name == name).count()
}

/// DeleteObjects has a single entity-tag slot, the entry's ETag. Codegen verifies that slot
/// before selecting this reader.
pub(crate) fn delete_objects_document(
    request: &MetaView<'_>,
    body: &[u8],
    document: &'static Document,
) -> Result<XmlNode, CodecError> {
    read_document(request, body, document, true)
}

fn read_document(
    request: &MetaView<'_>,
    body: &[u8],
    document: &'static Document,
    delete_objects: bool,
) -> Result<XmlNode, CodecError> {
    let limits = request.document_limits();
    match request.document_reading() {
        DocumentReading::Tree => {
            rustfs_gateway_xml::parse_with_limits(body, limits).map_err(|_| CodecError::malformed_xml(NOT_THE_DOCUMENT))
        }
        DocumentReading::RustFs => {
            let root_name = document.roots.first().copied().unwrap_or_default();
            let lifecycle = root_name == "LifecycleConfiguration";
            let capture_dates = lifecycle && request.captures_lifecycle_dates();
            let lifecycle_preset = lifecycle && request.rustfs_document_policy == RustFsDocumentPolicy::Lifecycle;
            let capture_retention = request.captures_retention_date() && root_name == "Retention";
            let read_scalar = |kind, raw: &str| match kind {
                // Let the typed decoder parse the whole number once. Keep the RustFS
                // rejection of leading whitespace, which the typed parser would trim.
                Scalar::Integer | Scalar::Long if lifecycle_preset => {
                    if raw.starts_with(char::is_whitespace) {
                        return Err(ScalarRefusal::Unreadable);
                    }
                    Ok(raw.to_owned())
                }
                Scalar::DateTime if lifecycle_preset => lifecycle_date(raw, capture_dates),
                Scalar::DateTime if capture_dates || capture_retention => date_time(raw, true),
                // Preserve the distinction between a bare wildcard and the literal tag "*".
                Scalar::EntityTag if delete_objects && (raw == "*" || super::delete_objects::is_strong_empty_text(raw)) => {
                    Ok(raw.to_owned())
                }
                _ => rustfs_scalar(kind, raw),
            };
            let strict_root = request.rustfs_document_policy == RustFsDocumentPolicy::StrictRoot;
            let cdata: &[Scalar] = if lifecycle_preset {
                &[Scalar::Text, Scalar::Boolean, Scalar::Integer, Scalar::Long, Scalar::DateTime]
            } else {
                &[]
            };
            let document = bound::read_with_policy(body, document, limits, &read_scalar, strict_root, cdata);
            let root = document.map_err(|refusal| match refusal {
                BoundRefusal::Uncarriable => {
                    CodecError::invalid_argument("the request body carries a value this gateway cannot carry exactly")
                }
                BoundRefusal::Missing => CodecError::new(ErrorCode::MISSING_REQUEST_BODY, "the request carries no body"),
                BoundRefusal::Absent => CodecError::invalid_argument("the request carries no document"),
                BoundRefusal::Document(bound::Reason::Root) if lifecycle_preset || (strict_root && root_name == "Retention") => {
                    CodecError::malformed_xml("the request body has the wrong root element").about(root_name)
                }
                BoundRefusal::Document(_) | BoundRefusal::Xml(_) => CodecError::malformed_xml(NOT_THE_DOCUMENT),
            })?;
            if lifecycle_preset {
                require_lifecycle_tag_keys(&root)?;
            }
            if capture_dates {
                request.capture_lifecycle_dates(&root)?;
            }
            if capture_retention {
                request.capture_retention_date(&root)?;
            }
            Ok(root)
        }
    }
}

// The RustFS preset rejects an absent Key. Explicit legacy replay must still carry
// absence to the handler, and an empty Key is a value error in either mode.
fn require_lifecycle_tag_keys(root: &XmlNode) -> Result<(), CodecError> {
    for filter in root.children_named("Rule").filter_map(|rule| rule.child("Filter")) {
        let nested = filter.children_named("And").flat_map(|and| and.children_named("Tag"));
        if filter
            .children_named("Tag")
            .chain(nested)
            .any(|tag| tag.child("Key").is_none())
        {
            return Err(CodecError::malformed_xml("the body omits a member the schema requires").about("Key"));
        }
    }
    Ok(())
}

/// One member value, read with the grammar legacy RustFS reads that kind with, and spelled the
/// way the generated decoder reads back the same value.
///
/// # Errors
///
/// [`ScalarRefusal::Unreadable`] where legacy RustFS refuses the value, and
/// [`ScalarRefusal::Uncarriable`] where it reads one this gateway cannot carry exactly.
pub fn rustfs_scalar(kind: Scalar, raw: &str) -> Result<String, ScalarRefusal> {
    match kind {
        Scalar::Text => Ok(raw.to_owned()),
        Scalar::Integer => leading_integer(raw, i128::from(i32::MIN), i128::from(i32::MAX)),
        Scalar::Long => leading_integer(raw, i128::from(i64::MIN), i128::from(i64::MAX)),
        Scalar::Boolean => match raw {
            // Legacy-compat (rustfs/backlog#2684): legacy RustFS reads exactly these four
            // spellings and refuses `True` or `tRUE`, which every other reader of an XML boolean
            // accepts or refuses together; the intended reading is the XML Schema boolean.
            "true" | "TRUE" => Ok("true".to_owned()),
            "false" | "FALSE" => Ok("false".to_owned()),
            _ => Err(ScalarRefusal::Unreadable),
        },
        Scalar::DateTime => date_time(raw, false),
        Scalar::HttpDate => http_date(raw),
        Scalar::EntityTag => entity_tag(raw),
    }
}

/// An integer as legacy RustFS reads one: an optional sign, then the longest run of digits.
///
/// Legacy-compat (rustfs/backlog#2684): the legacy reader takes `30.5` as 30 and
/// `+` as 0, and refuses ` 30` — it takes a leading run of digits and
/// ignores the rest of the text, and a lone sign is zero. A client's typo becomes a different
/// rule rather than a refusal. The intended reading is a whole-text integer, refused otherwise.
fn leading_integer(raw: &str, min: i128, max: i128) -> Result<String, ScalarRefusal> {
    let (negative, digits) = match raw.as_bytes() {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        bytes => (false, bytes),
    };
    let signed = digits.len() != raw.len();
    let run = digits.iter().take_while(|byte| byte.is_ascii_digit()).count();
    if !signed && run == 0 {
        return Err(ScalarRefusal::Unreadable);
    }
    let mut value: i128 = 0;
    for digit in digits.iter().take(run) {
        let digit = i128::from(digit - b'0');
        value = value
            .checked_mul(10)
            .and_then(|value| {
                if negative {
                    value.checked_sub(digit)
                } else {
                    value.checked_add(digit)
                }
            })
            .ok_or(ScalarRefusal::Unreadable)?;
        if value < min || value > max {
            return Err(ScalarRefusal::Unreadable);
        }
    }
    Ok(value.to_string())
}

fn digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    bytes
        .iter()
        .try_fold(0u32, |value, digit| value.checked_mul(10)?.checked_add(u32::from(digit - b'0')))
}

fn leap(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        2 if leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The preset must not turn an invalid separator or a sub-nanosecond instant into midnight.
fn lifecycle_date(raw: &str, retain_offset: bool) -> Result<String, ScalarRefusal> {
    let bytes = raw.as_bytes();
    let parsed = match bytes.get(10) {
        Some(b'T' | b't') => date_time(raw, retain_offset),
        _ => Err(ScalarRefusal::Unreadable),
    };
    match parsed {
        // Fractions start at byte 20. Only zeroes beyond the nine stored digits are lossless.
        Ok(_)
            if bytes.get(19) == Some(&b'.')
                && bytes
                    .get(29..)
                    .is_some_and(|tail| tail.iter().take_while(|b| b.is_ascii_digit()).any(|&b| b != b'0')) =>
        {
            Err(ScalarRefusal::Uncarriable)
        }
        // Let the typed decoder name the offending member after the shape checks.
        // Never hand it a spelling it accepts but RustFS refuses, such as +0000.
        Err(ScalarRefusal::Unreadable) if Timestamp::parse(raw.trim(), TimestampFormat::Iso8601).is_err() => Ok(raw.to_owned()),
        result => result,
    }
}

/// An RFC 3339 date-time as legacy RustFS reads one, spelled for the gateway's parser.
///
/// Legacy RustFS takes any one byte between the date and the time, not only `T`; a fractional
/// second of any length; `Z` in either case; an offset only as `±hh:mm`; and a leap second on the
/// last second of a month. The timestamp stores a UTC instant. Lifecycle and retention dispatches
/// that capture the source offset can retain it beside that instant. Other callers refuse nonzero offsets
/// because legacy RustFS can use them when it stores a date.
fn date_time(raw: &str, retain_offset: bool) -> Result<String, ScalarRefusal> {
    let unreadable = ScalarRefusal::Unreadable;
    // Any one byte separates the date from the time.
    let [
        y1,
        y2,
        y3,
        y4,
        b'-',
        o1,
        o2,
        b'-',
        d1,
        d2,
        _,
        h1,
        h2,
        b':',
        n1,
        n2,
        b':',
        s1,
        s2,
        after @ ..,
    ] = raw.as_bytes()
    else {
        return Err(unreadable);
    };
    let year = digits(&[*y1, *y2, *y3, *y4]).ok_or(unreadable)?;
    let month = digits(&[*o1, *o2]).ok_or(unreadable)?;
    let day = digits(&[*d1, *d2]).ok_or(unreadable)?;
    let hour = digits(&[*h1, *h2]).ok_or(unreadable)?;
    let minute = digits(&[*n1, *n2]).ok_or(unreadable)?;
    let second = digits(&[*s1, *s2]).ok_or(unreadable)?;
    let mut rest = after;
    let mut subsecond = "";
    if let Some(fraction) = rest.strip_prefix(b".") {
        let run = fraction.iter().take_while(|byte| byte.is_ascii_digit()).count();
        if run == 0 {
            return Err(unreadable);
        }
        // Keep the first nine digits, but consume the whole fraction before checking the zone.
        subsecond = raw.get(20..20 + run.min(9)).ok_or(unreadable)?;
        rest = fraction.get(run..).ok_or(unreadable)?;
    }
    let offset_minutes: i64 = match rest {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let hours = digits(&[*h1, *h2]).ok_or(unreadable)?;
            let minutes = digits(&[*m1, *m2]).ok_or(unreadable)?;
            if hours > 23 || minutes > 59 {
                return Err(unreadable);
            }
            let total = i64::from(hours * 60 + minutes);
            if *sign == b'-' { -total } else { total }
        }
        _ => return Err(unreadable),
    };
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) || hour > 23 || minute > 59 || second > 60 {
        return Err(unreadable);
    }
    if second == 60 {
        // The stand-in second must be the last one of a month in UTC.
        let local = i64::from(hour * 60 + minute) - offset_minutes;
        let (day_shift, utc) = (local.div_euclid(1440), local.rem_euclid(1440));
        let (utc_year, utc_month, utc_day) = shift_day(year, month, day, day_shift);
        if utc != 23 * 60 + 59 || utc_day != days_in_month(utc_year, utc_month) {
            return Err(unreadable);
        }
    }
    if offset_minutes != 0 && !retain_offset {
        return Err(ScalarRefusal::Uncarriable);
    }
    let zone = if retain_offset && rest.len() == 6 {
        std::str::from_utf8(rest).map_err(|_| unreadable)?
    } else {
        "Z"
    };
    // The calendar and clock digits already have their final widths. Only the separator,
    // leap second, fractional precision and zone spelling can change.
    let mut spelled = String::with_capacity(29 + zone.len());
    spelled.push_str(raw.get(..10).ok_or(unreadable)?);
    spelled.push('T');
    if second == 60 {
        spelled.push_str(raw.get(11..17).ok_or(unreadable)?);
        spelled.push_str("59.999999999");
    } else {
        spelled.push_str(raw.get(11..19).ok_or(unreadable)?);
        spelled.push('.');
        spelled.push_str(subsecond);
        spelled.push_str(&"000000000"[subsecond.len()..]);
    }
    spelled.push_str(zone);
    Timestamp::parse(&spelled, TimestampFormat::Iso8601).map_err(|_| ScalarRefusal::Uncarriable)?;
    Ok(spelled)
}

/// The calendar date `shift` days (−1, 0 or +1) away.
fn shift_day(year: u32, month: u32, day: u32, shift: i64) -> (u32, u32, u32) {
    match shift {
        -1 if day > 1 => (year, month, day - 1),
        -1 if month > 1 => (year, month - 1, days_in_month(year, month - 1)),
        -1 => (year.saturating_sub(1), 12, 31),
        1 if day < days_in_month(year, month) => (year, month, day + 1),
        1 if month < 12 => (year, month + 1, 1),
        1 => (year.saturating_add(1), 1, 1),
        _ => (year, month, day),
    }
}

/// An HTTP date as legacy RustFS reads one — the conditional-date grammar of `strict_date`, the
/// same reader in legacy RustFS — spelled as the gateway renders the instant; a year before 0000,
/// which that grammar reads and the gateway's timestamp cannot hold, is uncarriable.
fn http_date(raw: &str) -> Result<String, ScalarRefusal> {
    let instant = strict_http_date(raw).ok_or(ScalarRefusal::Unreadable)?;
    instant
        .render(TimestampFormat::HttpDate)
        .map_err(|_| ScalarRefusal::Uncarriable)
}

/// Every byte of an entity tag legacy RustFS reads between quotes: printable ASCII or a tab.
fn tag_bytes(value: &[u8]) -> bool {
    value
        .iter()
        .all(|&byte| byte.is_ascii() && (byte >= 32 && byte != 127 || byte == b'\t'))
}

/// An entity tag as legacy RustFS reads one, spelled for the gateway's parser.
///
/// Legacy RustFS reads `"v"` and `W/"v"`, then a bare run of letters, digits and `-`, and then —
/// as a strong tag — any other text of printable ASCII, quotes and spaces included. A tag the
/// gateway's entity tag cannot hold exactly (empty, or carrying a quote) is uncarriable.
fn entity_tag(raw: &str) -> Result<String, ScalarRefusal> {
    let bytes = raw.as_bytes();
    let (weak, value) = match bytes {
        [b'"', value @ .., b'"'] => {
            if !tag_bytes(value) {
                return Err(ScalarRefusal::Unreadable);
            }
            (false, value)
        }
        [b'W', b'/', b'"', value @ .., b'"'] => {
            if !tag_bytes(value) {
                return Err(ScalarRefusal::Unreadable);
            }
            (true, value)
        }
        // Legacy-compat (rustfs/backlog#2684): legacy RustFS reads any printable text as a strong
        // tag — `W/abc` as the tag `W/abc`, surrounding spaces included — where a strict reader
        // refuses a malformed tag. Kept, since a completion naming such a part is refused later by
        // its part check; the intended reading is RFC 9110's entity-tag grammar.
        _ if tag_bytes(bytes) => (false, bytes),
        _ => return Err(ScalarRefusal::Unreadable),
    };
    let value = core::str::from_utf8(value).map_err(|_| ScalarRefusal::Unreadable)?;
    let spelled = if weak {
        format!("W/\"{value}\"")
    } else {
        format!("\"{value}\"")
    };
    match ETag::parse_xml_text(&spelled) {
        Ok(tag) if tag.is_weak() == weak && tag.opaque_tag() == value => Ok(spelled),
        _ => Err(ScalarRefusal::Uncarriable),
    }
}

#[cfg(test)]
#[path = "document_tests.rs"]
mod tests;
