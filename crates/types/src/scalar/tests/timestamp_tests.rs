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

//! Timestamp cases: the four formats, the awkward instants, and the `Expires` rule.
//!
//! Responsible for: fixed vectors for each format, cross-format agreement, negative epochs, leap
//! seconds, out-of-range years, and the round-trip property.
//! NOT responsible for: which field uses which format — that binding lives in the IR — beyond
//! proving that using the wrong one fails loudly.
//! Upstream: [`crate::scalar::timestamp`]. Downstream: nothing.

use proptest::prelude::*;

use crate::scalar::{OpaqueString, Timestamp, TimestampFormat};

fn parse(value: &str, format: TimestampFormat) -> Timestamp {
    Timestamp::parse(value, format).unwrap_or_else(|error| panic!("{value:?} must parse: {error}"))
}

#[test]
fn epoch_zero_renders_in_every_format() {
    let epoch = Timestamp::UNIX_EPOCH;
    assert_eq!(
        epoch.render(TimestampFormat::HttpDate).expect("in range"),
        "Thu, 01 Jan 1970 00:00:00 GMT"
    );
    assert_eq!(epoch.render(TimestampFormat::Iso8601).expect("in range"), "1970-01-01T00:00:00.000Z");
    assert_eq!(epoch.render(TimestampFormat::Iso8601Basic).expect("in range"), "19700101T000000Z");
    assert_eq!(epoch.render(TimestampFormat::EpochSeconds).expect("never fails"), "0");
}

#[test]
fn c_ts_0002_the_xml_form_keeps_its_milliseconds() {
    let value = "2015-10-21T07:28:00.000Z";
    let ts = parse(value, TimestampFormat::Iso8601);
    assert_eq!(ts.render(TimestampFormat::Iso8601).expect("in range"), value);

    let with_millis = parse("2015-10-21T07:28:00.123Z", TimestampFormat::Iso8601);
    assert_eq!(with_millis.subsec_millis(), 123);
    assert_eq!(
        with_millis.render(TimestampFormat::Iso8601).expect("in range"),
        "2015-10-21T07:28:00.123Z"
    );
}

#[test]
fn iso8601_keeps_fixed_width_at_year_and_fraction_boundaries() {
    for (input, expected) in [
        ("0000-01-01T00:00:00.000999999Z", "0000-01-01T00:00:00.000Z"),
        ("0009-02-03T04:05:06.007Z", "0009-02-03T04:05:06.007Z"),
        ("1969-12-31T23:59:59.999999999Z", "1969-12-31T23:59:59.999Z"),
        ("9999-12-31T23:59:59.999Z", "9999-12-31T23:59:59.999Z"),
    ] {
        let actual = parse(input, TimestampFormat::Iso8601)
            .render(TimestampFormat::Iso8601)
            .expect("in range");
        assert_eq!(actual, expected);
    }
}

#[test]
fn iso8601_reuses_the_destination_at_fraction_and_calendar_boundaries() {
    let mut buffer = [0; 24];
    for (input, expected) in [
        ("9999-12-31T23:59:59.999999999Z", "9999-12-31T23:59:59.999Z"),
        ("0000-01-01T00:00:00.000Z", "0000-01-01T00:00:00.000Z"),
        ("1969-12-31T23:59:59.007Z", "1969-12-31T23:59:59.007Z"),
    ] {
        let value = parse(input, TimestampFormat::Iso8601);
        assert_eq!(value.render_iso8601_into(&mut buffer).expect("representable"), expected);
        assert_eq!(buffer.as_slice(), expected.as_bytes());
    }
}

#[test]
fn n_iso8601_leaves_the_destination_intact_when_the_instant_has_no_wire_form() {
    let mut buffer = [b'x'; 24];
    for value in [
        Timestamp::default(),
        Timestamp::from_secs(-62_167_219_201),
        Timestamp::from_secs(253_402_300_800),
    ] {
        assert!(value.render_iso8601_into(&mut buffer).is_err());
        assert_eq!(buffer, [b'x'; 24]);
    }
}

#[test]
fn iso8601_rejects_instants_just_outside_four_digit_years() {
    for seconds in [-62_167_219_201, 253_402_300_800] {
        assert!(Timestamp::from_secs(seconds).render(TimestampFormat::Iso8601).is_err());
    }
}

#[test]
fn c_ts_0003_the_basic_form_is_the_signature_date() {
    let ts = parse("20130524T000000Z", TimestampFormat::Iso8601Basic);
    assert_eq!(ts.secs(), 1_369_353_600);
    // The same instant, spelled the two other ways, must agree — a systematic offset in the
    // calendar arithmetic would have to be identical in all three to hide here.
    assert_eq!(ts, parse("2013-05-24T00:00:00Z", TimestampFormat::Iso8601));
    assert_eq!(ts, parse("Fri, 24 May 2013 00:00:00 GMT", TimestampFormat::HttpDate));
    assert_eq!(ts.render(TimestampFormat::Iso8601Basic).expect("in range"), "20130524T000000Z");
}

#[test]
fn http_date_reuses_the_wire_buffer_and_discards_subseconds() {
    let mut buffer = [0; 29];
    for (input, expected) in [
        ("9999-12-31T23:59:59.999Z", "Fri, 31 Dec 9999 23:59:59 GMT"),
        ("0000-01-01T00:00:00.000Z", "Sat, 01 Jan 0000 00:00:00 GMT"),
        ("1969-12-31T23:59:59.999Z", "Wed, 31 Dec 1969 23:59:59 GMT"),
        ("2000-02-29T05:04:03.001Z", "Tue, 29 Feb 2000 05:04:03 GMT"),
    ] {
        let value = parse(input, TimestampFormat::Iso8601);
        assert_eq!(value.render_http_date_into(&mut buffer).expect("representable"), expected);
        assert_eq!(buffer.as_slice(), expected.as_bytes());
        assert_eq!(value.render(TimestampFormat::HttpDate).expect("owned date"), expected);
    }
}

#[test]
fn n_invalid_http_dates_never_overwrite_a_previous_header() {
    let mut buffer = *b"Thu, 01 Jan 1970 00:00:00 GMT";
    for value in [
        Timestamp::default(),
        Timestamp::from_secs(-62_167_219_201),
        Timestamp::from_secs(253_402_300_800),
    ] {
        assert!(value.render_http_date_into(&mut buffer).is_err());
        assert_eq!(&buffer, b"Thu, 01 Jan 1970 00:00:00 GMT");
    }
}

#[test]
fn the_two_obsolete_http_date_formats_are_accepted_but_never_emitted() {
    let fixdate = parse("Sun, 06 Nov 1994 08:49:37 GMT", TimestampFormat::HttpDate);
    assert_eq!(parse("Sunday, 06-Nov-94 08:49:37 GMT", TimestampFormat::HttpDate), fixdate);
    assert_eq!(parse("Sun Nov  6 08:49:37 1994", TimestampFormat::HttpDate), fixdate);
    assert_eq!(
        fixdate.render(TimestampFormat::HttpDate).expect("in range"),
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "output is always IMF-fixdate"
    );
}

#[test]
fn an_iso8601_offset_is_applied_rather_than_ignored() {
    let utc = parse("2015-10-21T07:28:00Z", TimestampFormat::Iso8601);
    assert_eq!(parse("2015-10-21T15:28:00+08:00", TimestampFormat::Iso8601), utc);
    assert_eq!(parse("2015-10-21T02:28:00-05:00", TimestampFormat::Iso8601), utc);
    assert_eq!(parse("2015-10-21T15:28:00+0800", TimestampFormat::Iso8601), utc);
}

#[test]
fn c_ts_n001_expires_is_returned_verbatim() {
    // The header is user-controlled metadata and is routinely not a date. Anything that parses and
    // re-renders it either fails or silently rewrites what the caller stored.
    for value in ["not-a-date", "", "Thu, 01 Dec 1994 16:00:00 GMT", "0"] {
        let opaque = OpaqueString::new(value.to_owned());
        assert_eq!(opaque.as_str(), value);
        assert_eq!(opaque.to_string(), value);
    }
}

#[test]
fn c_ts_n003_a_format_mismatch_is_a_parse_failure() {
    // Last-Modified spelled as ISO 8601, and the object-lock header spelled as an HTTP date: each
    // must fail against the format the field is bound to, or a wrong binding goes unnoticed.
    assert!(Timestamp::parse("2015-10-21T07:28:00Z", TimestampFormat::HttpDate).is_err());
    assert!(Timestamp::parse("Sun, 06 Nov 1994 08:49:37 GMT", TimestampFormat::Iso8601).is_err());
    assert!(Timestamp::parse("2015-10-21T07:28:00Z", TimestampFormat::Iso8601Basic).is_err());
    assert!(Timestamp::parse("20130524T000000Z", TimestampFormat::Iso8601).is_err());
}

#[test]
fn c_ts_n004_a_leap_second_is_rejected() {
    let error = Timestamp::parse("2016-12-31T23:59:60Z", TimestampFormat::Iso8601)
        .expect_err("a leap second is not representable as a Unix instant");
    assert!(error.reason().contains("time of day"));
}

#[test]
fn c_ts_n005_negative_epoch_seconds_are_supported() {
    assert_eq!(parse("-1", TimestampFormat::EpochSeconds).secs(), -1);
    assert_eq!(
        parse("-1", TimestampFormat::EpochSeconds)
            .render(TimestampFormat::Iso8601)
            .expect("in range"),
        "1969-12-31T23:59:59.000Z"
    );

    // A fraction on a negative value moves further into the past, and must survive a round trip.
    let fractional = parse("-1.5", TimestampFormat::EpochSeconds);
    assert_eq!(fractional.secs(), -2);
    assert_eq!(fractional.subsec_nanos(), 500_000_000);
    assert_eq!(fractional.render(TimestampFormat::EpochSeconds).expect("never fails"), "-1.5");

    let just_before_epoch = parse("-0.5", TimestampFormat::EpochSeconds);
    assert_eq!(just_before_epoch.secs(), -1);
    assert_eq!(just_before_epoch.render(TimestampFormat::EpochSeconds).expect("never fails"), "-0.5");
}

#[test]
fn c_ts_n006_the_object_lock_header_only_accepts_iso8601() {
    // `x-amz-object-lock-retain-until-date` is the one header bound to ISO 8601. Feeding it an
    // HTTP date must fail rather than be reinterpreted.
    assert!(Timestamp::parse("Fri, 21 Dec 2012 00:00:00 GMT", TimestampFormat::Iso8601).is_err());
    assert!(Timestamp::parse("2012-12-21T00:00:00Z", TimestampFormat::Iso8601).is_ok());
}

#[test]
fn c_objectlock_0001_the_object_lock_header_only_accepts_iso8601() {
    // c-objectlock-0001 / q-timestamp-0011: this is the one header bound to ISO 8601. Feeding it an
    // HTTP date must fail rather than be reinterpreted.
    let quirk = "q-timestamp-0011";
    ::core::assert!(
        Timestamp::parse("Fri, 21 Dec 2012 00:00:00 GMT", TimestampFormat::Iso8601).is_err(),
        "{}",
        quirk
    );
    ::core::assert!(Timestamp::parse("2012-12-21T00:00:00Z", TimestampFormat::Iso8601).is_ok(), "{}", quirk);
}

#[test]
fn c_ts_n007_out_of_range_values_are_rejected_not_wrapped() {
    assert!(Timestamp::parse("99999-01-01T00:00:00Z", TimestampFormat::Iso8601).is_err());
    assert!(Timestamp::parse("2015-13-01T00:00:00Z", TimestampFormat::Iso8601).is_err());
    assert!(Timestamp::parse("2015-02-30T00:00:00Z", TimestampFormat::Iso8601).is_err());
    assert!(Timestamp::parse("2015-10-21T24:00:00Z", TimestampFormat::Iso8601).is_err());
    assert!(Timestamp::parse("9223372036854775807", TimestampFormat::EpochSeconds).is_ok());
    assert!(
        Timestamp::parse("99999999999999999999", TimestampFormat::EpochSeconds).is_err(),
        "an epoch value beyond i64 is a parse error, not a wrap"
    );
    // Rendering an instant that no four-digit year can express fails instead of emitting nonsense.
    assert!(Timestamp::from_secs(i64::MAX).render(TimestampFormat::Iso8601).is_err());
    assert!(Timestamp::from_secs(i64::MIN).render(TimestampFormat::HttpDate).is_err());
}

#[test]
fn leap_days_are_handled_on_both_sides_of_the_century_rule() {
    // 2000 is a leap year, 1900 and 2100 are not.
    assert!(Timestamp::parse("2000-02-29T00:00:00Z", TimestampFormat::Iso8601).is_ok());
    assert!(Timestamp::parse("1900-02-29T00:00:00Z", TimestampFormat::Iso8601).is_err());
    assert!(Timestamp::parse("2100-02-29T00:00:00Z", TimestampFormat::Iso8601).is_err());
    assert!(Timestamp::parse("2016-02-29T00:00:00Z", TimestampFormat::Iso8601).is_ok());
}

#[test]
fn malformed_inputs_are_rejected() {
    for value in [
        "",
        "Z",
        "2015-10-21",
        "2015-10-21T07:28:00",
        "2015/10/21T07:28:00Z",
        "2015-10-21T07:28:00+99:00",
    ] {
        assert!(
            Timestamp::parse(value, TimestampFormat::Iso8601).is_err(),
            "{value:?} is not an ISO 8601 instant"
        );
    }
    for value in [
        "",
        "Tue 15 Nov 1994 08:12:31 GMT",
        "Xyz, 15 Nov 1994 08:12:31 GMT",
        "Tue, 15 Foo 1994 08:12:31 GMT",
        "Tue, 15 Nov 1994 08:12:31 UTC",
    ] {
        assert!(
            Timestamp::parse(value, TimestampFormat::HttpDate).is_err(),
            "{value:?} is not an HTTP date"
        );
    }
    for value in ["", "1e9", "1.", "abc", "--1"] {
        assert!(
            Timestamp::parse(value, TimestampFormat::EpochSeconds).is_err(),
            "{value:?} is not an epoch value"
        );
    }
}

proptest! {
    /// Rendering and re-parsing is the identity for every whole-second instant in range, in every
    /// format that carries one.
    #[test]
    fn whole_second_round_trip(secs in -62_135_596_800i64..253_402_300_799i64) {
        let ts = Timestamp::from_secs(secs);
        for format in [
            TimestampFormat::HttpDate,
            TimestampFormat::Iso8601,
            TimestampFormat::Iso8601Basic,
            TimestampFormat::EpochSeconds,
        ] {
            let rendered = ts.render(format).expect("the range is the representable one");
            let reparsed = Timestamp::parse(&rendered, format).expect("what we render, we parse");
            prop_assert_eq!(reparsed, ts, "format {:?} rendered {}", format, rendered);
        }
    }

    /// Millisecond precision survives the ISO 8601 form, which is the only format that carries it.
    #[test]
    fn millisecond_round_trip(secs in 0i64..4_102_444_800i64, millis in 0u32..1000) {
        let ts = Timestamp::from_secs_nanos(secs, millis * 1_000_000).expect("below one second");
        let rendered = ts.render(TimestampFormat::Iso8601).expect("in range");
        prop_assert_eq!(Timestamp::parse(&rendered, TimestampFormat::Iso8601).expect("valid"), ts);
    }
}

/// Negative (rustfs/gateway#1013) — a value of a format's exact byte length that holds a
/// multi-byte character is refused, never sliced inside that character. Every wire date form is
/// ASCII, so the refusal loses no valid date. The first case is the decode_diff fuzz reproducer:
/// `response-expires=Thu%99%matchL0A00%matchL` decodes to 24 bytes with U+FFFD at offset 3.
#[test]
fn a_non_ascii_value_is_refused_in_every_format_without_panicking() {
    let cases: &[(&str, TimestampFormat)] = &[
        ("Thu\u{fffd}matchL0A00%matchL", TimestampFormat::HttpDate),
        ("Sun N\u{e9}v  6 08:49:37 1994", TimestampFormat::HttpDate),
        ("Sun, 06 N\u{e9}v 1994 08:49:3 GMT", TimestampFormat::HttpDate),
        ("Sun, 0\u{e9}Nov 1994 08:49:37 GMT", TimestampFormat::HttpDate),
        ("Sunday, 06-N\u{e9}v-94 08:49:37 GMT", TimestampFormat::HttpDate),
        ("Sunday, 06-Nov-94 08:49:\u{e9} GMT", TimestampFormat::HttpDate),
        ("202\u{e9}-01-02T03:04:05Z", TimestampFormat::Iso8601),
        ("2026-01-02T03:04:0\u{e9}Z", TimestampFormat::Iso8601),
        ("2026-01-02T03:04:05+0\u{e9}", TimestampFormat::Iso8601),
        ("2026010\u{e9}T030405Z", TimestampFormat::Iso8601Basic),
        ("20260102T03040\u{e9}Z", TimestampFormat::Iso8601Basic),
        ("17672256\u{e9}", TimestampFormat::EpochSeconds),
        ("1767225600.\u{e9}", TimestampFormat::EpochSeconds),
    ];
    for (value, format) in cases {
        let outcome = std::panic::catch_unwind(|| Timestamp::parse(value, *format));
        assert!(matches!(outcome, Ok(Err(_))), "{value:?} as {format:?} must be refused, not {outcome:?}");
    }
}

#[test]
fn n_iso8601_utc_offset_outside_four_digit_year_range_is_refused() {
    for value in [
        "9999-12-31T23:59:59-23:59",
        "9999-12-31T23:59:59-00:01",
        "0000-01-01T00:00:00+23:59",
        "0000-01-01T00:00:00+00:01",
    ] {
        assert!(
            Timestamp::parse(value, TimestampFormat::Iso8601).is_err(),
            "{value:?} pushes UTC outside 0000..=9999 and must not parse"
        );
    }
    for value in [
        "9999-12-31T23:59:59+00:00",
        "0000-01-01T00:00:00-00:00",
        "9999-12-31T23:00:00+01:00",
    ] {
        let ts = Timestamp::parse(value, TimestampFormat::Iso8601).expect("in-range UTC instant must parse");
        assert!(ts.render(TimestampFormat::Iso8601).is_ok(), "{value:?} must round-trip render");
    }
}

#[test]
fn n_iso8601_empty_fraction_is_refused() {
    for value in [
        "2026-01-02T03:04:05.Z",
        "2026-01-02T03:04:05.z",
        "2026-01-02T03:04:05.+00:00",
        "2026-01-02T03:04:05.-05:00",
    ] {
        assert!(
            Timestamp::parse(value, TimestampFormat::Iso8601).is_err(),
            "{value:?} has a dot with no fractional digits"
        );
    }
    assert!(Timestamp::parse("2026-01-02T03:04:05.0Z", TimestampFormat::Iso8601).is_ok());
}

#[test]
fn n_http_date_invalid_separator_bytes_are_refused() {
    for value in [
        "Tue, 15XNov 1994 08:12:31 GMT",
        "Tue, 15 NovX1994 08:12:31 GMT",
        "Tue, 15 Nov 1994X08:12:31 GMT",
        "Tue, 15 Nov 1994  8:12:31 GMT",
        "Sunday, 06XNov-94 08:49:37 GMT",
        "Sunday, 06-NovX94 08:49:37 GMT",
        "Sunday, 06-Nov-94X08:49:37 GMT",
        "SunXNov  6 08:49:37 1994",
        "Sun NovX 6 08:49:37 1994",
        "Sun Nov \t6 08:49:37 1994",
        "Sun Nov  6X08:49:37 1994",
        "Sun Nov  6 08:49:37X1994",
    ] {
        assert!(
            Timestamp::parse(value, TimestampFormat::HttpDate).is_err(),
            "{value:?} has malformed HTTP-date separator bytes"
        );
    }
    for value in [
        "Tue, 15 Nov 1994 08:12:31 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
        "Sun Nov 16 08:49:37 1994",
    ] {
        assert!(
            Timestamp::parse(value, TimestampFormat::HttpDate).is_ok(),
            "{value:?} is a valid HTTP-date"
        );
    }
}

#[test]
fn n_epoch_seconds_i64_min_does_not_collide_with_wire_placeholder() {
    use crate::WirePlaceholder as _;

    for raw in ["-9223372036854775808", "-9223372036854775808.0", "-9223372036854775807.5"] {
        let parsed = Timestamp::parse(raw, TimestampFormat::EpochSeconds).expect("valid i64::MIN epoch instant");
        assert!(!parsed.is_wire_placeholder(), "{raw} must not collide with WirePlaceholder");
        assert_ne!(parsed, Timestamp::default(), "{raw} must not equal Timestamp::default()");
        assert!(parsed.render(TimestampFormat::EpochSeconds).is_ok(), "{raw} must render");
    }
    assert!(Timestamp::default().is_wire_placeholder());
    assert!(Timestamp::default().render(TimestampFormat::EpochSeconds).is_err());
}
