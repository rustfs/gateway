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

//! The query string, indexed once and read without allocating.
//!
//! Responsible for: splitting a query string into parameters exactly once, refusing repeated
//! single-valued parameters and escaped parameter names, and handing out borrowed slices of the
//! original string.
//! NOT responsible for: percent-decoding (a value is decoded once, later, by whoever consumes
//! it), interpreting any parameter, or deciding which operation a query selects — that is the
//! route table's, in P4-01.
//! Upstream: this crate's `limits`, `reject` and `text`. Downstream: `wire`, the route table, and
//! the canonical-query-string builder in `rustfs-gateway-sig`.
//!
//! # Why an index and not a map
//!
//! A `HashMap<String, String>` costs two allocations per parameter — measured at roughly twelve
//! `malloc` calls for one `ListObjectsV2` request — and destroys the two things the layers above
//! need: the arrival order, which SigV4's canonical query string depends on, and the fact that a
//! parameter appeared twice, which is a rejection rather than a merge. [`QueryIndex`] stores
//! nothing but offsets into the string the request already owns, inline for the parameter counts
//! that actually occur.

use core::fmt;

use smallvec::SmallVec;

use crate::limits::{LimitKind, Limits};
use crate::reject::WireReject;

mod generated {
    include!("../../../generated/subresource_bits.rs");
}

const _: () = assert!(generated::SUBRESOURCE_COUNT <= u64::BITS as usize);

/// Returns the generated routing bit for one query key, or zero when no route selector uses it.
#[must_use]
pub fn subresource_bit(key: &str) -> u64 {
    generated::subresource_bit(key)
}

/// How many parameters an index holds before it reaches for the heap.
const INLINE_PARAMS: usize = 8;

// Keep the public spelling inventory and the parser's duplicate bits in one place.
macro_rules! single_valued_params {
    ($($bit:literal => $name:literal),+ $(,)?) => {
        /// Query parameters whose S3 semantics are single-valued, and which are refused when repeated.
        ///
        /// The same reasoning as [`SINGLE_VALUED_HEADERS`](crate::SINGLE_VALUED_HEADERS): a repeated
        /// parameter is two answers to one question, and which one wins differs between the components
        /// that will read this request (s3s#176). A pagination parameter is as dangerous as an identity
        /// one here — a signer that canonicalises both copies and a lister that reads the first produce a
        /// signature that covers a listing nobody performed.
        pub const SINGLE_VALUED_QUERY_PARAMS: &[&str] = &[$($name),+];

        // A reused bit would reject requests with two different names.
        const _: () = assert!((0u32 $(| (1 << $bit))+).count_ones() as usize == SINGLE_VALUED_QUERY_PARAMS.len());

        fn single_valued_param(key: &str) -> Option<(u32, &'static str)> {
            match key {
                $($name => Some((1 << $bit, $name)),)+
                _ => None,
            }
        }
    };
}

single_valued_params! {
    0 => "versionId",
    1 => "uploadId",
    2 => "partNumber",
    3 => "list-type",
    4 => "max-keys",
    5 => "max-parts",
    6 => "max-uploads",
    7 => "continuation-token",
    8 => "start-after",
    9 => "marker",
    10 => "key-marker",
    11 => "upload-id-marker",
    12 => "version-id-marker",
    13 => "part-number-marker",
    14 => "prefix",
    15 => "delimiter",
    16 => "encoding-type",
    17 => "response-content-type",
    18 => "response-content-disposition",
    19 => "X-Amz-Signature",
    20 => "X-Amz-Credential",
    21 => "X-Amz-Date",
    22 => "X-Amz-Expires",
    23 => "X-Amz-SignedHeaders",
    24 => "X-Amz-Algorithm",
    25 => "X-Amz-Security-Token",
    26 => "X-Amz-S3session-Token",
}

/// One parameter's position within the query string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Param {
    key_start: u16,
    key_end: u16,
    value_start: u16,
    value_end: u16,
}

impl Param {
    #[inline]
    fn matches_key(&self, raw: &str, key: &str) -> bool {
        if key.is_empty() {
            // Keep the empty slice fallback when an index is paired with a different string.
            return slice(raw, self.key_start, self.key_end).is_empty();
        }
        raw.as_bytes().get(usize::from(self.key_start)..usize::from(self.key_end)) == Some(key.as_bytes())
    }
}

/// Offsets of every parameter in a query string.
///
/// Owned and `'static`, but holds no text: it indexes the query string stored alongside it on the
/// [`WireRequest`](crate::WireRequest). Offsets rather than references is what keeps the request
/// a plain struct instead of a self-referential one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryIndex {
    params: SmallVec<[Param; INLINE_PARAMS]>,
    subresource_mask: u64,
}

impl QueryIndex {
    /// Indexes a query string, applying every acceptance-time query rule.
    ///
    /// Empty segments (`a=1&&b=2`) are skipped rather than indexed; a parameter with no `=` gets
    /// an empty value, which is how S3's flag parameters (`?acl`, `?uploads`) arrive.
    ///
    /// # Errors
    ///
    /// * [`WireReject::LimitExceeded`] — the query string or the parameter count is over budget.
    /// * [`WireReject::MalformedQuery`] — a control character in the query string.
    /// * [`WireReject::AmbiguousQueryParameterName`] — a percent-escape in a parameter *name*.
    ///   Real clients never escape one; an escaped spelling gives a parameter a second name, so a
    ///   duplicate check that runs before decoding and a lookup that runs after it disagree about
    ///   what the request contained.
    /// * [`WireReject::DuplicateSingleValuedQuery`] — a single-valued parameter appeared twice.
    pub fn parse(raw: &str, limits: &Limits) -> Result<Self, WireReject> {
        if raw.is_empty() {
            return Ok(Self::default());
        }
        if raw.len() > limits.query_bytes() {
            return Err(WireReject::LimitExceeded(LimitKind::QueryBytes));
        }
        // RFC 3986 forbids all C0 controls (including HTAB) and DEL in raw query strings.
        // Bitwise OR lets the compiler vectorize the scan. Check one block at
        // a time so an early control byte never requires scanning a long tail.
        if raw.as_bytes().chunks(256).any(|chunk| {
            chunk
                .iter()
                .fold(false, |found, &byte| found | (byte <= 0x1F) | (byte == 0x7F))
        }) {
            return Err(WireReject::MalformedQuery);
        }

        let mut params: SmallVec<[Param; INLINE_PARAMS]> = SmallVec::new();
        let mut seen_single = 0u32;
        let mut subresource_mask = 0u64;
        // Query bytes are capped at u16::MAX. Only an ASCII '&' splits the
        // string, so both offsets stay on UTF-8 boundaries even for non-ASCII keys.
        let mut offset = 0usize;
        while let Some(rest @ [first, ..]) = raw.as_bytes().get(offset..) {
            if *first == b'&' {
                offset = offset.saturating_add(1);
                continue;
            }
            if params.len() >= limits.max_query_params {
                return Err(WireReject::LimitExceeded(LimitKind::QueryParams));
            }

            let segment_start = offset;
            let end = memchr::memchr(b'&', rest).map_or(raw.len(), |at| offset.saturating_add(at));
            offset = end.saturating_add(1);
            let segment = raw.get(segment_start..end).ok_or(WireReject::MalformedQuery)?;

            // The first '=' ends the name. Percent signs after it belong to the raw value.
            let (key, value_start_relative) = match memchr::memchr2(b'=', b'%', segment.as_bytes()) {
                Some(at) if segment.as_bytes().get(at) == Some(&b'%') => return Err(WireReject::AmbiguousQueryParameterName),
                Some(at) => (segment.get(..at).unwrap_or(""), at.saturating_add(1)),
                None => (segment, segment.len()),
            };
            if let Some((bit, name)) = single_valued_param(key) {
                if seen_single & bit != 0 {
                    return Err(WireReject::DuplicateSingleValuedQuery(name));
                }
                seen_single |= bit;
            }

            let key_start = to_offset(segment_start)?;
            let key_end = to_offset(segment_start.saturating_add(key.len()))?;
            let value_start = to_offset(segment_start.saturating_add(value_start_relative))?;
            let value_end = to_offset(end)?;
            subresource_mask |= subresource_bit(key);
            params.push(Param {
                key_start,
                key_end,
                value_start,
                value_end,
            });
        }
        Ok(Self {
            params,
            subresource_mask,
        })
    }

    /// How many parameters were indexed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.params.len()
    }

    /// Whether the query string held no parameters.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.params.is_empty()
    }

    /// Whether the index stayed inline, meaning indexing this query allocated nothing.
    ///
    /// Exposed so the allocation budget this layer promises can be asserted rather than claimed.
    #[must_use]
    pub fn is_inline(&self) -> bool {
        !self.params.spilled()
    }

    /// The generated routing-key mask formed while this index scanned the query string.
    #[must_use]
    pub const fn subresource_mask(&self) -> u64 {
        self.subresource_mask
    }
}

/// Narrows an offset to the `u16` the index stores, which the query-byte ceiling guarantees fits.
fn to_offset(value: usize) -> Result<u16, WireReject> {
    u16::try_from(value).map_err(|_| WireReject::LimitExceeded(LimitKind::QueryBytes))
}

/// A borrowed slice of the query string, by stored offsets.
fn slice(raw: &str, start: u16, end: u16) -> &str {
    raw.get(usize::from(start)..usize::from(end)).unwrap_or("")
}

/// A borrowed, allocation-free view over one request's query parameters.
///
/// Values are returned exactly as they appeared, still percent-encoded. Decoding is a separate,
/// once-only step performed by whoever needs the decoded value; decoding here would mean every
/// consumer either decodes again or works from a value that no longer matches what was signed.
/// `Debug` reports query shape without formatting parameter names or values.
#[derive(Clone, Copy)]
pub struct QueryView<'a> {
    raw: &'a str,
    index: &'a QueryIndex,
}

impl fmt::Debug for QueryView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueryView")
            .field("query_bytes", &self.raw.len())
            .field("params", &self.index.len())
            .field("inline", &self.index.is_inline())
            .finish()
    }
}

impl<'a> QueryView<'a> {
    /// Pairs a query string with its index.
    #[must_use]
    pub fn new(raw: &'a str, index: &'a QueryIndex) -> Self {
        Self { raw, index }
    }

    /// The query string as it arrived.
    #[must_use]
    pub fn as_str(&self) -> &'a str {
        self.raw
    }

    /// How many parameters are present.
    #[must_use]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Whether there are no parameters.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Whether the underlying index stayed off the heap. See [`QueryIndex::is_inline`].
    #[must_use]
    pub fn is_inline(&self) -> bool {
        self.index.is_inline()
    }

    /// The routing-key mask formed by the underlying index.
    #[must_use]
    pub const fn subresource_mask(&self) -> u64 {
        self.index.subresource_mask()
    }

    /// The first value for a name, still percent-encoded.
    #[inline]
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&'a str> {
        if self.index.is_empty() {
            return None;
        }
        self.find(key)
            .map(|param| slice(self.raw, param.value_start, param.value_end))
    }

    /// Whether a name is present.
    #[inline]
    #[must_use]
    pub fn contains(&self, key: &str) -> bool {
        !self.index.is_empty() && self.find(key).is_some()
    }

    fn find(&self, key: &str) -> Option<&Param> {
        self.index.params.iter().find(|param| param.matches_key(self.raw, key))
    }

    /// How many times a name appears.
    #[inline]
    #[must_use]
    pub fn count(&self, key: &str) -> usize {
        if self.index.is_empty() {
            return 0;
        }
        self.index
            .params
            .iter()
            .filter(|param| param.matches_key(self.raw, key))
            .count()
    }

    /// Every parameter, in arrival order.
    ///
    /// Arrival order is preserved because SigV4's canonical query string is built from it and
    /// because a re-ordered view would hide a repeated parameter behind a merge.
    pub fn iter(&self) -> impl Iterator<Item = (&'a str, &'a str)> {
        let raw = self.raw;
        self.index
            .params
            .iter()
            .map(move |param| (slice(raw, param.key_start, param.key_end), slice(raw, param.value_start, param.value_end)))
    }
}

#[cfg(test)]
mod tests {
    use super::{QueryIndex, QueryView, SINGLE_VALUED_QUERY_PARAMS, subresource_bit};
    use crate::{LimitKind, Limits, WireReject};

    #[test]
    fn routing_mask_is_formed_during_the_only_query_scan() {
        let parsed = QueryIndex::parse("analytics&id=x&prefix=ignored", &Limits::default());
        assert!(parsed.is_ok(), "the fixture query must parse");
        let Some(index) = parsed.ok() else {
            return;
        };
        assert_eq!(index.subresource_mask(), subresource_bit("analytics") | subresource_bit("id"));
        assert_eq!(subresource_bit("prefix"), 0, "non-selector keys must not consume a bit");
    }

    #[test]
    fn overlapping_selectors_match_only_complete_case_sensitive_names() -> Result<(), WireReject> {
        let limits = Limits::default();
        let selectors = QueryIndex::parse("part&partNumber=1&uploadId=x&uploads", &limits)?;
        assert_eq!(selectors.subresource_mask().count_ones(), 4);
        for key in ["par", "partnumber", "partNumbers", "uploadID", "upload", "uploadsX"] {
            assert_eq!(QueryIndex::parse(key, &limits)?.subresource_mask(), 0, "{key}");
        }
        Ok(())
    }

    #[test]
    fn every_single_value_rejects_a_repeat_after_the_inline_capacity() {
        let limits = Limits::default();
        let all = SINGLE_VALUED_QUERY_PARAMS.join("=x&");
        for name in SINGLE_VALUED_QUERY_PARAMS {
            let raw = format!("{all}&&{name}=second");
            assert_eq!(
                QueryIndex::parse(&raw, &limits),
                Err(WireReject::DuplicateSingleValuedQuery(name)),
                "{name}"
            );
        }
    }

    #[test]
    fn empty_query_has_no_parameters_or_routing_bits() {
        assert_eq!(QueryIndex::parse("", &Limits::default()), Ok(QueryIndex::default()));
    }

    #[test]
    fn empty_segments_preserve_byte_offsets_at_the_query_ceiling() -> Result<(), WireReject> {
        let limits = Limits {
            max_query_bytes: usize::MAX,
            max_query_params: 2,
            ..Limits::default()
        };
        let tail = "é=%26=&&&uploads";
        let raw = format!("{}{tail}", "&".repeat(Limits::QUERY_BYTES_CEILING - tail.len()));
        let index = QueryIndex::parse(&raw, &limits)?;
        assert_eq!(QueryView::new(&raw, &index).iter().collect::<Vec<_>>(), [("é", "%26="), ("uploads", "")]);
        assert_eq!(
            QueryIndex::parse(&format!("{raw}&"), &limits),
            Err(WireReject::LimitExceeded(LimitKind::QueryBytes))
        );
        assert_eq!(
            QueryIndex::parse("&&é=&&uploads&&&x", &limits),
            Err(WireReject::LimitExceeded(LimitKind::QueryParams))
        );
        assert_eq!(QueryIndex::parse("&&é=&&%26", &limits), Err(WireReject::AmbiguousQueryParameterName));
        Ok(())
    }

    #[test]
    fn only_the_name_rejects_percent_signs() -> Result<(), WireReject> {
        let limits = Limits::default();
        for raw in ["flag%", "x=1&é%20=y", "a%=%25", "prefix=x&%"] {
            assert_eq!(QueryIndex::parse(raw, &limits), Err(WireReject::AmbiguousQueryParameterName), "{raw}");
        }
        let raw = "prefix=%25=a%2Fb";
        let index = QueryIndex::parse(raw, &limits)?;
        assert_eq!(QueryView::new(raw, &index).get("prefix"), Some("%25=a%2Fb"));
        Ok(())
    }

    #[test]
    fn repeated_other_keys_retain_their_order_and_raw_values() -> Result<(), WireReject> {
        let raw = "prefix=a&&Prefix=b&other=x%26y&Prefix=c&other=a=b&=1&=2";
        let index = QueryIndex::parse(raw, &Limits::default())?;
        assert_eq!(
            QueryView::new(raw, &index).iter().collect::<Vec<_>>(),
            [
                ("prefix", "a"),
                ("Prefix", "b"),
                ("other", "x%26y"),
                ("Prefix", "c"),
                ("other", "a=b"),
                ("", "1"),
                ("", "2")
            ]
        );
        Ok(())
    }

    #[test]
    fn raw_controls_at_scan_boundaries_are_rejected() {
        let limits = Limits::default();
        for offset in [0usize, 15, 16, 31, 32, 255, 256, 257, 511, 512] {
            for byte in (0..=0x1f).chain([0x7f]) {
                let mut raw = "x".repeat(offset);
                raw.push(char::from(byte));
                assert_eq!(QueryIndex::parse(&raw, &limits), Err(WireReject::MalformedQuery), "{offset} {byte}");
            }
        }
    }

    #[test]
    fn raw_control_after_a_duplicate_still_wins() {
        let raw = format!("prefix=a&prefix=b{}\t", "x".repeat(256));
        assert_eq!(QueryIndex::parse(&raw, &Limits::default()), Err(WireReject::MalformedQuery));
    }

    #[test]
    fn encoded_controls_and_non_ascii_values_stay_raw() -> Result<(), WireReject> {
        let value = format!("{}%00%1F%7Fé~", "a".repeat(255));
        let raw = format!("prefix={value}");
        let index = QueryIndex::parse(&raw, &Limits::default())?;
        assert_eq!(QueryView::new(&raw, &index).get("prefix"), Some(value.as_str()));
        Ok(())
    }

    #[test]
    fn parameter_limit_takes_precedence_over_a_duplicate() {
        let limits = Limits {
            max_query_params: 1,
            ..Limits::default()
        };
        assert_eq!(
            QueryIndex::parse("prefix&prefix=two", &limits),
            Err(WireReject::LimitExceeded(LimitKind::QueryParams))
        );
    }

    #[test]
    fn lookups_match_iteration_for_repeated_and_missing_names() -> Result<(), WireReject> {
        let raw = "tag=x%26y&Tag=t&tag=second&=empty&flag&é=first&aa=other&ab=last&é=second";
        let index = QueryIndex::parse(raw, &Limits::default())?;
        let query = QueryView::new(raw, &index);
        for key in ["tag", "Tag", "é", "", "flag", "ab", "TAG", "t", "tags", "è", "ac", "missing"] {
            let matches = || query.iter().filter(|(name, _)| *name == key);
            let first = matches().next().map(|(_, value)| value);
            let count = matches().count();
            assert_eq!(
                (query.get(key), query.contains(key), query.count(key)),
                (first, first.is_some(), count),
                "{key:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn mismatched_query_keeps_the_empty_slice_fallback() -> Result<(), WireReject> {
        let index = QueryIndex::parse("a=b&c=d", &Limits::default())?;
        for raw in ["", "é", "😀"] {
            let query = QueryView::new(raw, &index);
            assert_eq!((query.get(""), query.contains(""), query.count("")), (Some(""), true, 2));
        }
        Ok(())
    }
}
