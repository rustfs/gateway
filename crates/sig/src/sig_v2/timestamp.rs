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

//! SigV2's request timestamp, normalised into the one [`AmzDate`] the skew rule already takes.
//!
//! Responsible for: reading the timestamp a SigV2 request carries — `x-amz-date` when it is
//! present (ISO 8601 basic, or an RFC 1123 / RFC 2822 date with `GMT` or a numeric `±HHMM`
//! offset), `Date` otherwise (the HTTP-date spellings with `GMT`, `+0000` or `-0000`) — and
//! turning it into an [`AmzDate`].
//! Also SigV4's header timestamp ([`sigv4_header_timestamp`]), which shares the `Date` grammar.
//! NOT responsible for: comparing it against anything. The window, the receipt and the overflow
//! rules are [`crate::enforce_clock_skew`]'s, unchanged and uncopied: this module exists so that
//! SigV2 reaches that one function rather than growing a second skew rule beside it.
//! Upstream: [`crate::parse::AmzDate`]. Downstream: [`crate::SecurityFloor::admit`].
//!
//! # Why a second spelling exists at all
//!
//! SigV4 fixed the timestamp format; SigV2 predates that and rides on HTTP's own `Date` header,
//! which is an RFC 1123 date. botocore's `HmacV1Auth` writes `formatdate(usegmt=True)` and
//! aws-sdk-js v2 writes `Date.prototype.toUTCString()` — both produce `GMT`, while AWS's own
//! SigV2 documentation example carries `+0000`, and botocore's `_gen_date` for a caller-supplied
//! `Date` writes `-0000` (RFC 5322's spelling of "UTC, offset unknown").
//!
//! SigV2 clients also send a nonzero numeric UTC offset in `x-amz-date`: appliances configured in
//! a local timezone do, and AWS accepts the offset and judges skew by the instant it names
//! (rustfs/rustfs#9336). [`parse_sigv2_x_amz_date`] therefore applies a `±HHMM` offset to the
//! parsed civil fields and renders the resulting UTC instant in the one [`AmzDate`] form. The
//! offset is read only to find that instant; the signature still covers the raw header bytes
//! exactly as sent. A `Date` header keeps HTTP's grammar ([`parse_sigv2_date`]), so a nonzero
//! offset is admitted in `x-amz-date` and refused in `Date`.
//!
//! The numeric offset is four ASCII digits after its mandatory sign: hours `00..=23` and minutes
//! `00..=59`. An offset or local date that does not name an instant, or whose UTC year falls
//! outside `0000..=9999`, is refused. `GMT`, `+0000` and `-0000` name UTC; lowercase zones, `UTC`,
//! `+00:00` and a missing sign remain refused.
//!
//! SigV4 reads the same `Date` grammar: a header-signed request that carries no `x-amz-date` is
//! dated by its `Date` header (rustfs/gateway#809), which [`crate::SecurityFloor`] hands to
//! [`parse_sigv2_date`] so the two schemes share one reading of an HTTP date.
//!
//! The weekday is required to be three ASCII letters and is otherwise not interpreted. Checking
//! that it agrees with the date would reject a request over a field that carries no information
//! the date does not already carry, and AWS does not check it either.

use http::HeaderMap;

use crate::parse::AmzDate;
use crate::verdict::AuthError;

/// The `x-amz-date` header, whose presence also empties the `{Date}` slot of the string-to-sign.
const X_AMZ_DATE_HEADER: &str = "x-amz-date";
/// The HTTP `Date` header, in its lowercase spelling.
const DATE_HEADER: &str = "date";

/// The length of `Www, DD Mmm YYYY HH:MM:SS GMT`.
const RFC1123_GMT_LEN: usize = 29;
/// The length of `Www, DD Mmm YYYY HH:MM:SS +HHMM`, either sign.
const RFC1123_NUMERIC_LEN: usize = 31;

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a http::HeaderValue>, AuthError> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(AuthError::AuthorizationHeaderMalformed);
    }
    Ok(first)
}

/// Reads the timestamp a SigV2 header-authenticated request was signed at.
///
/// `x-amz-date` wins when it is present, which is the same precedence the string-to-sign uses for
/// its `{Date}` slot: a client that sends both signs against `x-amz-date`, so the skew check must
/// judge the same field the signature covers. `x-amz-date` is read by
/// [`parse_sigv2_x_amz_date`], which admits RFC 2822 numeric offsets; a `Date` fallback is read by
/// [`parse_sigv2_date`] and keeps HTTP's UTC-only grammar. A request carrying neither, or
/// duplicating either, is refused — SigV2 with no timestamp is a signature with no expiry.
///
/// # Errors
///
/// [`AuthError::AuthorizationHeaderMalformed`] when neither header is present, when either header
/// appears more than once, when the chosen one is not UTF-8, or when it is not in the spelling its
/// header admits.
pub fn signed_timestamp(headers: &HeaderMap) -> Result<AmzDate, AuthError> {
    let amz = single_header(headers, X_AMZ_DATE_HEADER)?;
    let date = single_header(headers, DATE_HEADER)?;
    match (amz, date) {
        (Some(value), _) => parse_sigv2_x_amz_date(value.to_str().map_err(|_| AuthError::AuthorizationHeaderMalformed)?),
        (None, Some(value)) => parse_sigv2_date(value.to_str().map_err(|_| AuthError::AuthorizationHeaderMalformed)?),
        (None, None) => Err(AuthError::AuthorizationHeaderMalformed),
    }
}

/// Reads the timestamp a SigV4 header-signed request was signed at: `x-amz-date` in ISO 8601 basic
/// form when it is present, else the HTTP `Date` header in the RFC 1123 form (rustfs/gateway#809).
///
/// `x-amz-date` wins when both are present, which is the header the string-to-sign is dated with;
/// whether a `Date` that supplies the timestamp is signed is `SignedHeaderSet::parse_and_enforce`'s
/// to refuse. A request carrying neither, or duplicating either, is refused.
///
/// # Errors
///
/// [`AuthError::AuthorizationHeaderMalformed`] when neither header is present, when either header
/// appears more than once, when the chosen one is not UTF-8, or when it is not in the spelling its
/// header admits.
pub fn sigv4_header_timestamp(headers: &HeaderMap) -> Result<AmzDate, AuthError> {
    let amz = single_header(headers, X_AMZ_DATE_HEADER)?;
    let date = single_header(headers, DATE_HEADER)?;
    let (value, http_date) = match (amz, date) {
        (Some(value), _) => (value, false),
        (None, Some(value)) => (value, true),
        (None, None) => return Err(AuthError::AuthorizationHeaderMalformed),
    };
    let raw = value.to_str().map_err(|_| AuthError::AuthorizationHeaderMalformed)?;
    if http_date {
        parse_sigv2_date(raw)
    } else {
        AmzDate::parse(raw)
    }
}

/// Parses the shared HTTP-date grammar into an [`AmzDate`]: the ISO 8601 basic form, or RFC 1123
/// ending in `GMT`, `+0000` or `-0000`.
///
/// This is the grammar for a `Date` header (SigV2 and SigV4). A nonzero numeric offset is refused
/// here, preserving HTTP-date grammar; SigV2 `x-amz-date` uses [`parse_sigv2_x_amz_date`].
///
/// # Errors
///
/// [`AuthError::AuthorizationHeaderMalformed`] for every deviation. Which form was closer to
/// correct is not reported: it is a hint about the parser, not about the request.
pub fn parse_sigv2_date(raw: &str) -> Result<AmzDate, AuthError> {
    parse_timestamp(raw, false)
}

/// Parses a SigV2 `x-amz-date` value into an [`AmzDate`]: the ISO 8601 basic form, RFC 1123 ending
/// in `GMT`, or RFC 2822 ending in a numeric `±HHMM` offset (zero or nonzero).
///
/// The ISO 8601 basic form (`20260102T030405Z`) is tried first and is [`AmzDate::parse`] verbatim.
/// The RFC 1123 form is rewritten into that same spelling and handed to the same parser, so every
/// range rule — month, day, hour, minute, second — has exactly one implementation. A nonzero
/// numeric offset subtracts an eastward offset, or adds a westward one, to reach the UTC instant;
/// the result is rendered back into [`AmzDate`] for the skew rule.
///
/// # Errors
///
/// [`AuthError::AuthorizationHeaderMalformed`] for every deviation. Which form was closer to
/// correct is not reported: it is a hint about the parser, not about the request.
pub fn parse_sigv2_x_amz_date(raw: &str) -> Result<AmzDate, AuthError> {
    parse_timestamp(raw, true)
}

fn parse_timestamp(raw: &str, numeric_offsets: bool) -> Result<AmzDate, AuthError> {
    if let Ok(stamp) = AmzDate::parse(raw) {
        return Ok(stamp);
    }
    let bytes = raw.as_bytes();
    let offset_seconds = match bytes.len() {
        RFC1123_GMT_LEN => match raw.get(26..) {
            Some("GMT") => 0,
            _ => return Err(AuthError::AuthorizationHeaderMalformed),
        },
        RFC1123_NUMERIC_LEN => {
            let zone = raw.get(26..).ok_or(AuthError::AuthorizationHeaderMalformed)?;
            match zone {
                "+0000" | "-0000" => 0,
                _ if numeric_offsets => numeric_offset_seconds(zone)?,
                _ => return Err(AuthError::AuthorizationHeaderMalformed),
            }
        }
        _ => return Err(AuthError::AuthorizationHeaderMalformed),
    };
    // Every fixed separator at once, so no arm of this grammar can be relaxed on its own.
    match (
        bytes.get(3),
        bytes.get(4),
        bytes.get(7),
        bytes.get(11),
        bytes.get(16),
        bytes.get(19),
        bytes.get(22),
        bytes.get(25),
    ) {
        (Some(b','), Some(b' '), Some(b' '), Some(b' '), Some(b' '), Some(b':'), Some(b':'), Some(b' ')) => {}
        _ => return Err(AuthError::AuthorizationHeaderMalformed),
    }
    let weekday = raw.get(..3).ok_or(AuthError::AuthorizationHeaderMalformed)?;
    if !weekday.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err(AuthError::AuthorizationHeaderMalformed);
    }
    let day = decimal(raw.get(5..7).ok_or(AuthError::AuthorizationHeaderMalformed)?)?;
    let month = i64::from(month_number(raw.get(8..11).ok_or(AuthError::AuthorizationHeaderMalformed)?)?);
    let year = decimal(raw.get(12..16).ok_or(AuthError::AuthorizationHeaderMalformed)?)?;
    let hour = decimal(raw.get(17..19).ok_or(AuthError::AuthorizationHeaderMalformed)?)?;
    let minute = decimal(raw.get(20..22).ok_or(AuthError::AuthorizationHeaderMalformed)?)?;
    let second = decimal(raw.get(23..25).ok_or(AuthError::AuthorizationHeaderMalformed)?)?;
    // Handed straight back to `AmzDate::parse`: it is the one place that decides whether a digit
    // run is a date, and rewriting the spelling must not become a second opinion about the ranges.
    let stamp = AmzDate::parse(&format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z"))?;
    match offset_seconds {
        0 => Ok(stamp),
        offset => {
            // The offset arithmetic is on real civil dates only: `unix_seconds` refuses an
            // impossible local day instead of letting it roll into the next month.
            let local_seconds = crate::clock::unix_seconds(&stamp).ok_or(AuthError::AuthorizationHeaderMalformed)?;
            let utc_seconds = local_seconds
                .checked_sub(offset)
                .ok_or(AuthError::AuthorizationHeaderMalformed)?;
            crate::clock::amz_date_from_unix_seconds(utc_seconds).ok_or(AuthError::AuthorizationHeaderMalformed)
        }
    }
}

/// The signed seconds a four-digit `±HHMM` offset is east of UTC; eastward offsets are positive.
fn numeric_offset_seconds(zone: &str) -> Result<i64, AuthError> {
    let bytes = zone.as_bytes();
    let sign = match bytes.first() {
        Some(b'+') => 1i64,
        Some(b'-') => -1i64,
        _ => return Err(AuthError::AuthorizationHeaderMalformed),
    };
    let (hour, minute) = match bytes.get(1..) {
        Some([h1, h2, m1, m2]) => (two_digits(*h1, *h2)?, two_digits(*m1, *m2)?),
        _ => return Err(AuthError::AuthorizationHeaderMalformed),
    };
    if hour > 23 || minute > 59 {
        return Err(AuthError::AuthorizationHeaderMalformed);
    }
    Ok(sign * (hour * 3_600 + minute * 60))
}

/// An ASCII digit run as a decimal integer; every caller slices a fixed two- or four-digit field.
fn decimal(text: &str) -> Result<i64, AuthError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(AuthError::AuthorizationHeaderMalformed);
    }
    text.parse::<i64>().map_err(|_| AuthError::AuthorizationHeaderMalformed)
}

/// The value of two ASCII digits.
fn two_digits(hi: u8, lo: u8) -> Result<i64, AuthError> {
    if !hi.is_ascii_digit() || !lo.is_ascii_digit() {
        return Err(AuthError::AuthorizationHeaderMalformed);
    }
    Ok(i64::from(hi - b'0') * 10 + i64::from(lo - b'0'))
}

/// The three-letter English month names RFC 1123 uses, and nothing else.
///
/// A `match` rather than a comparison: `crates/sig/src/sig_v2/` may not contain `==` at all, and
/// the rule is worth keeping even where the operands are month names.
fn month_number(name: &str) -> Result<u8, AuthError> {
    let number = match name.as_bytes() {
        b"Jan" => 1,
        b"Feb" => 2,
        b"Mar" => 3,
        b"Apr" => 4,
        b"May" => 5,
        b"Jun" => 6,
        b"Jul" => 7,
        b"Aug" => 8,
        b"Sep" => 9,
        b"Oct" => 10,
        b"Nov" => 11,
        b"Dec" => 12,
        _ => return Err(AuthError::AuthorizationHeaderMalformed),
    };
    Ok(number)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Positive: an RFC 2822 numeric offset names the UTC instant the ISO 8601 basic form spells,
    /// subtracting an eastward offset and adding a westward one, across day, month and year
    /// boundaries (rustfs/rustfs#9336).
    #[test]
    fn a_numeric_offset_names_the_same_instant() {
        for (spelled, basic) in [
            ("Tue, 27 Mar 2007 19:36:42 +0100", "20070327T183642Z"),
            ("Sat, 19 Dec 2026 15:03:29 +0100", "20261219T140329Z"),
            ("Mon, 14 Sep 2026 03:16:56 -0001", "20260914T031756Z"),
            ("Mon, 14 Sep 2026 03:16:56 -0100", "20260914T041656Z"),
            ("Sun, 27 Dec 2026 01:28:23 -0530", "20261227T065823Z"),
            ("Mon, 28 Dec 2026 06:57:30 +2359", "20261227T065830Z"),
            ("Sat, 26 Dec 2026 06:59:30 -2359", "20261227T065830Z"),
            ("Fri, 01 Jan 2027 00:30:00 +0100", "20261231T233000Z"),
            ("Sun, 31 Dec 2026 23:30:00 -0100", "20270101T003000Z"),
            ("Mon, 29 Feb 2016 00:15:00 +0100", "20160228T231500Z"),
            ("Wed, 01 Jan 2020 00:30:00 +0530", "20191231T190000Z"),
            ("Fri, 01 Jan 0000 01:00:00 +0100", "00000101T000000Z"),
            ("Thu, 31 Dec 9999 22:59:59 -0100", "99991231T235959Z"),
            ("Sat, 19 Dec 2026 15:03:29 -0000", "20261219T150329Z"),
        ] {
            let expected = AmzDate::parse(basic).expect("a UTC timestamp");
            assert_eq!(parse_sigv2_x_amz_date(spelled).as_ref(), Ok(&expected), "{spelled}");
        }
    }

    /// Negative: the shared HTTP-date reader still refuses nonzero offsets, so a `Date` header
    /// (SigV2 fallback or SigV4 Date) keeps the UTC-only grammar.
    #[test]
    fn n_the_date_reader_refuses_nonzero_offsets() {
        for spelled in [
            "Mon, 14 Sep 2026 03:16:56 -0001",
            "Mon, 14 Sep 2026 03:16:56 -0100",
            "Tue, 27 Mar 2007 19:36:42 +0100",
        ] {
            assert_eq!(
                parse_sigv2_date(spelled).err(),
                Some(AuthError::AuthorizationHeaderMalformed),
                "{spelled}"
            );
        }
    }

    /// Positive: the three spellings of UTC — `GMT`, `+0000` and botocore's `-0000` — are one
    /// instant, and it is the instant the ISO 8601 basic form names.
    #[test]
    fn the_three_utc_spellings_are_one_instant() {
        let basic = AmzDate::parse("20260914T031656Z").expect("a timestamp");
        for spelled in [
            "Mon, 14 Sep 2026 03:16:56 GMT",
            "Mon, 14 Sep 2026 03:16:56 +0000",
            "Mon, 14 Sep 2026 03:16:56 -0000",
        ] {
            assert_eq!(parse_sigv2_date(spelled).as_ref(), Ok(&basic), "{spelled}");
        }
    }

    /// Negative: a zone that is not `GMT` or a four-digit signed `±HHMM` offset, an hour outside
    /// `00..=23`, a minute outside `00..=59`, and any extra or missing byte are refused.
    #[test]
    fn n_a_malformed_or_out_of_range_zone_is_refused() {
        for spelled in [
            "Mon, 14 Sep 2026 03:16:56 gmt",
            "Mon, 14 Sep 2026 03:16:56 UTC",
            "Mon, 14 Sep 2026 03:16:56 +00:00",
            "Mon, 14 Sep 2026 03:16:56 +2400",
            "Mon, 14 Sep 2026 03:16:56 -2400",
            "Mon, 14 Sep 2026 03:16:56 +2360",
            "Mon, 14 Sep 2026 03:16:56 +0060",
            "Mon, 14 Sep 2026 03:16:56 +0160",
            "Mon, 14 Sep 2026 03:16:56 +010",
            "Mon, 14 Sep 2026 03:16:56 +01000",
            "Mon, 14 Sep 2026 03:16:56 + 0100",
            "Mon, 14 Sep 2026 03:16:56 +01O0",
            "Mon, 14 Sep 2026 03:16:56 ++0100",
            "Mon, 14 Sep 2026 03:16:56 --0100",
        ] {
            assert_eq!(
                parse_sigv2_x_amz_date(spelled).err(),
                Some(AuthError::AuthorizationHeaderMalformed),
                "{spelled}"
            );
        }
    }

    /// Negative: an offset does not excuse a day that does not exist, an out-of-range clock field,
    /// or a leap second in the local timestamp.
    #[test]
    fn n_a_numeric_offset_does_not_normalize_an_impossible_local_timestamp() {
        for spelled in [
            "Sun, 31 Sep 2026 12:00:00 +0100",
            "Mon, 30 Feb 2026 12:00:00 +0100",
            "Mon, 29 Feb 2026 12:00:00 -0530",
            "Mon, 14 Sep 2026 24:00:00 +0100",
            "Mon, 14 Sep 2026 03:16:60 +0100",
            "Mon, 14 Sep 2026 03:60:00 -0530",
            "Fri, 01 Jan 0000 00:30:00 +0100",
            "Thu, 31 Dec 9999 23:30:00 -0100",
        ] {
            assert_eq!(
                parse_sigv2_x_amz_date(spelled).err(),
                Some(AuthError::AuthorizationHeaderMalformed),
                "{spelled}"
            );
        }
    }

    /// Positive: `x-amz-date` with a numeric offset is read through `signed_timestamp`, while a
    /// `Date` header with the same offset keeps the HTTP-date grammar and is refused there and by
    /// SigV4's Date fallback.
    #[test]
    fn a_numeric_offset_is_read_in_x_amz_date_and_not_in_date() {
        let mut amz = HeaderMap::new();
        amz.insert(
            http::header::HeaderName::from_static("x-amz-date"),
            http::HeaderValue::from_static("Sat, 19 Dec 2026 15:03:29 +0100"),
        );
        assert_eq!(
            signed_timestamp(&amz).map(|stamp| stamp.as_str().to_owned()),
            Ok("20261219T140329Z".to_owned())
        );

        let mut date = HeaderMap::new();
        date.insert(http::header::DATE, http::HeaderValue::from_static("Sat, 19 Dec 2026 15:03:29 +0100"));
        assert!(matches!(signed_timestamp(&date), Err(AuthError::AuthorizationHeaderMalformed)));
        assert!(matches!(sigv4_header_timestamp(&date), Err(AuthError::AuthorizationHeaderMalformed)));
    }

    /// Negative: a request carrying no timestamp at all is refused, not treated as "now".
    #[test]
    fn a_request_without_a_timestamp_is_refused() {
        assert_eq!(signed_timestamp(&HeaderMap::new()).err(), Some(AuthError::AuthorizationHeaderMalformed));
    }

    /// Negative: duplicate `Date` or `x-amz-date` headers are refused by both timestamp readers so
    /// direct callers cannot read only the first header line while canonicalization joins all lines.
    #[test]
    fn n_duplicate_date_or_amz_date_headers_are_refused() {
        let mut dup_date = HeaderMap::new();
        dup_date.append(http::header::DATE, http::HeaderValue::from_static("Mon, 14 Sep 2026 03:16:56 GMT"));
        dup_date.append(http::header::DATE, http::HeaderValue::from_static("Mon, 14 Sep 2026 03:16:57 GMT"));
        assert!(matches!(signed_timestamp(&dup_date), Err(AuthError::AuthorizationHeaderMalformed)));
        assert!(matches!(sigv4_header_timestamp(&dup_date), Err(AuthError::AuthorizationHeaderMalformed)));

        let mut amz_with_dup_date = dup_date;
        amz_with_dup_date.insert(
            http::header::HeaderName::from_static("x-amz-date"),
            http::HeaderValue::from_static("20260914T031656Z"),
        );
        assert!(matches!(
            signed_timestamp(&amz_with_dup_date),
            Err(AuthError::AuthorizationHeaderMalformed)
        ));
        assert!(matches!(
            sigv4_header_timestamp(&amz_with_dup_date),
            Err(AuthError::AuthorizationHeaderMalformed)
        ));

        let mut dup_amz = HeaderMap::new();
        let amz_name = http::header::HeaderName::from_static("x-amz-date");
        dup_amz.append(amz_name.clone(), http::HeaderValue::from_static("20260914T031656Z"));
        dup_amz.append(amz_name, http::HeaderValue::from_static("20260914T031657Z"));
        assert!(matches!(signed_timestamp(&dup_amz), Err(AuthError::AuthorizationHeaderMalformed)));
        assert!(matches!(sigv4_header_timestamp(&dup_amz), Err(AuthError::AuthorizationHeaderMalformed)));
    }
}
