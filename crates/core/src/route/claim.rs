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

//! A dialect's reviewed path-prefix claims and the path templates inside them (ADR-0024).
//!
//! Responsible for: [`PathClaim`] and its grammar, [`PathTemplate`] and its allocation-free
//! matcher, and [`PathParams`] — the values a matched template yields once routing is done.
//! NOT responsible for: the table that routes claimed rows and checks their overlaps (`claimed`),
//! whether a dialect may claim a prefix (the overlay review and the per-dialect rules are
//! `crate::dialect`'s), the S3 table (`table`, `compiled`), or what a handler does with a value.
//! Upstream: nothing but `std`. Downstream: `claimed`, `crate::dialect`, `crate::request_context`.
//!
//! # Why a claim is its own table rather than one more predicate
//!
//! The S3 table's lattice treats the path and the target as independent dimensions, so a row on a
//! path literal still overlaps every S3 row on the same method and target and, under
//! [`super::ShadowingPolicy::EveryOverlap`], owes one declaration per pair: ten for a `GET` and
//! eleven for a `PUT` (rustfs/backlog#1744). A claim removes its prefix from S3 routing instead.
//! The router asks the claim table first. A request inside a claim is answered by a claimed row or
//! by nothing, never by an S3 row. Disjointness from S3 is then structural, and the only overlaps
//! left to review are between two rows inside one claim.
//!
//! # What a claim covers
//!
//! A path-style request on the standard endpoint, with no ARN, whose raw path is the prefix or
//! continues it with `/`. A virtual-hosted request is never covered: its whole path is an object
//! key in the host's bucket. The prefix is compared byte for byte with the raw path, as every
//! routing value is (see `selector`'s module docs), so `/rustfs/%61dmin/…` is an ordinary S3 object
//! request for the decoded key, authorised as one.
//!
//! # Why a claim is at least two segments deep
//!
//! In a path-style request the first segment is the bucket. A one-segment claim such as `/health`
//! or `/rustfs` would take a whole bucket of that name away from S3. A two-segment claim takes only
//! the path-style spelling of the keys under its second segment, in that one bucket. That is what
//! RustFS's admin router does to a bucket named `rustfs` or `minio` today. The bucket itself, every
//! other key in it, and the same keys spelled virtual-hosted all stay S3.
//!
//! # Matching
//!
//! A template is a sequence of segments, each a literal or a `{parameter}`, and may end in one
//! catch-all `{*name}`. Matching splits the raw path on `/` and compares segment for segment,
//! without allocating. A parameter matches one non-empty raw segment that is not a dot segment in
//! any spelling and carries no encoded `/` or `\`, so a parameter can never span two segments or
//! climb out of one. Decoding happens once, after routing, in [`PathTemplate::extract`], which also
//! refuses control bytes and invalid UTF-8.
//!
//! A catch-all is the one exception, and it is written as one: it takes the rest of the raw path
//! after the separator before it, one byte or more, separators included, as the catch-all of
//! RustFS's `matchit` router does (ADR-0036). Its value is decoded once by the gateway's one name
//! decoder — a `%` without two hexadecimal digits stays as it is — and only a value that is not
//! UTF-8 is refused: what the rest names is data its handler validates.
//!
//! An opaque `{+name}` capture uses that same decoding boundary for exactly one nonempty raw
//! segment (ADR-0040). Encoded separators and dot segments are data; raw `/` still separates
//! segments. The ordinary `{name}` spelling stays strict. Bucket bindings retain their own
//! validation; an opaque capture is never evidence that its value is safe as a filesystem path.
//! A terminal v5 `{name}:action` binds the strict parameter before the literal action suffix.

use std::fmt;
use std::str::FromStr;

#[path = "claim_values.rs"]
mod values;
use values::{decode_opaque, decode_parameter};

/// RFC 3986's unreserved bytes, used by claims and ordinary template literals.
const fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

// ── the claim ────────────────────────────────────────────────────────────────────────────────

/// Why a [`PathClaim`] was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimRejection {
    /// The prefix does not start with `/`.
    NotAbsolute,
    /// The prefix ends with `/`. A claim names whole segments; matching adds the separator.
    TrailingSlash,
    /// Two adjacent separators.
    EmptySegment,
    /// A `.` or `..` segment.
    DotSegment,
    /// A byte outside RFC 3986's unreserved set: a `%`, a brace, a space.
    ForbiddenCharacter,
    /// Fewer segments than the assembly permits: two for the S3 table, one for an independent service.
    ShadowsABucket,
    /// No reason written.
    NoReason,
    /// No evidence, or a blank evidence entry.
    NoEvidence,
}

impl ClaimRejection {
    /// Why, in one sentence.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAbsolute => "a claim is an absolute path prefix and starts with '/'",
            Self::TrailingSlash => "a claim names whole segments and does not end with '/'",
            Self::EmptySegment => "a claim has no empty segment",
            Self::DotSegment => "a claim has no '.' or '..' segment",
            Self::ForbiddenCharacter => "a claim spells only unreserved characters: letters, digits, '-', '.', '_', '~'",
            Self::ShadowsABucket => "a claim needs a namespace segment; the S3 assembly requires two to preserve bucket routing",
            Self::NoReason => "a claim says why the dialect owns this prefix",
            Self::NoEvidence => "a claim carries at least one source, and no blank one",
        }
    }
}

impl fmt::Display for ClaimRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A path prefix a dialect takes away from S3 routing, and the review that allows it.
///
/// Reviewed data, like [`super::ShadowingDecl`]: it lives in the dialect's overlay beside the
/// operations it serves, and the start-up posture report lists every installed claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathClaim {
    /// The prefix, `/segment[/…]`, with no trailing `/`. Ordinary S3 assemblies require two
    /// segments; [`crate::Dialect::assemble_for_service`] permits one namespace segment.
    pub prefix: &'static str,
    /// Why this dialect owns the prefix. Written by a human; read by whoever changes it.
    pub reason: &'static str,
    /// Where the claim comes from: one URL per source. Must be non-empty.
    pub evidence: &'static [&'static str],
}

impl PathClaim {
    /// Why this claim cannot be installed, or `None` when it can.
    #[must_use]
    pub fn rejection(&self) -> Option<ClaimRejection> {
        self.rejection_with_depth(2)
    }

    /// An independently assembled service has no S3 buckets to shadow.
    pub(crate) fn service_rejection(&self) -> Option<ClaimRejection> {
        self.rejection_with_depth(1)
    }

    fn rejection_with_depth(&self, minimum_depth: usize) -> Option<ClaimRejection> {
        let Some(rest) = self.prefix.strip_prefix('/') else {
            return Some(ClaimRejection::NotAbsolute);
        };
        if rest.is_empty() {
            return Some(ClaimRejection::ShadowsABucket);
        }
        if rest.ends_with('/') {
            return Some(ClaimRejection::TrailingSlash);
        }
        let mut depth = 0_usize;
        for segment in rest.split('/') {
            if segment.is_empty() {
                return Some(ClaimRejection::EmptySegment);
            }
            if segment == "." || segment == ".." {
                return Some(ClaimRejection::DotSegment);
            }
            if !segment.bytes().all(is_unreserved) {
                return Some(ClaimRejection::ForbiddenCharacter);
            }
            depth = depth.saturating_add(1);
        }
        if depth < minimum_depth {
            return Some(ClaimRejection::ShadowsABucket);
        }
        if self.reason.trim().is_empty() {
            return Some(ClaimRejection::NoReason);
        }
        if self.evidence.is_empty() || self.evidence.iter().any(|source| source.trim().is_empty()) {
            return Some(ClaimRejection::NoEvidence);
        }
        None
    }

    /// Whether a raw request path is inside this claim: the prefix itself, or the prefix
    /// continued by `/`. `/rustfs/adminx` is not inside `/rustfs/admin`.
    #[must_use]
    pub fn covers(&self, raw_path: &str) -> bool {
        raw_path
            .strip_prefix(self.prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }

    /// Whether one path could be inside both claims: they are equal, or one is nested in the other.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.covers(other.prefix) || other.covers(self.prefix)
    }

    /// The claim's segments, in order.
    pub fn segments(&self) -> impl Iterator<Item = &'static str> {
        let prefix: &'static str = self.prefix;
        prefix.strip_prefix('/').unwrap_or(prefix).split('/')
    }
}

// ── the template ─────────────────────────────────────────────────────────────────────────────

/// One template segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Segment {
    /// Matches exactly this raw segment. Empty only as the last segment of a template written
    /// with a trailing `/`, which matches a request path with that trailing `/` and nothing else
    /// (ADR-0030): RustFS registers `POST /rustfs/admin/v3/heal/` that way.
    Literal(&'static str),
    /// Binds one raw segment, after stripping an optional literal action suffix.
    Parameter(&'static str, &'static str),
    /// `{+name}`: one nonempty raw segment, decoded as opaque UTF-8 data (ADR-0040).
    OpaqueParameter(&'static str),
    /// `{*name}`, only as the last segment: matches the rest of the raw path after the separator
    /// before it, one byte or more, and binds it to this name (ADR-0036). RustFS registers
    /// `POST /rustfs/admin/v3/heal/{bucket}/{*prefix}` that way.
    CatchAll(&'static str),
}

impl Segment {
    /// The name a parameter or a catch-all binds.
    const fn name(self) -> Option<&'static str> {
        match self {
            Self::Parameter(name, _) | Self::OpaqueParameter(name) | Self::CatchAll(name) => Some(name),
            Self::Literal(_) => None,
        }
    }
}

/// Why a [`PathTemplate`] was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemplateRejection {
    /// The template does not start with `/`.
    NotAbsolute,
    /// Two adjacent separators, or no segment at all. A trailing `/` is not one of these: it is
    /// an empty last literal, matched exactly (ADR-0030).
    EmptySegment,
    /// A `.` or `..` literal segment.
    DotSegment,
    /// A literal byte outside the unreserved set or the terminal v5 action syntax.
    ForbiddenCharacter,
    /// A parameter that is not `{name}`, `{+name}` or `{*name}` with a lowercase name.
    MalformedParameter,
    /// A parameter sharing its segment with unsupported literal text, such as `{id}.zip`.
    ParameterWithAffix,
    /// The same parameter name twice.
    DuplicateParameter,
    /// A catch-all `{*name}` that is not the last segment: it takes the rest of the path, so
    /// nothing can follow it (ADR-0036).
    CatchAllNotLast,
}

impl TemplateRejection {
    /// Why, in one sentence.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAbsolute => "a template is an absolute path and starts with '/'",
            Self::EmptySegment => "a template has no empty segment except a trailing '/'",
            Self::DotSegment => "a template has no '.' or '..' literal segment",
            Self::ForbiddenCharacter => "a template literal uses unreserved bytes or a terminal v5 resource:action",
            Self::MalformedParameter => "a parameter is a whole segment `{name}`, `{+name}` or `{*name}` with a lowercase name",
            Self::ParameterWithAffix => "only a final v5 strict parameter may have a literal action suffix",
            Self::DuplicateParameter => "a parameter name appears once per template",
            Self::CatchAllNotLast => "a catch-all parameter `{*name}` is the template's last segment",
        }
    }
}

impl fmt::Display for TemplateRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn is_parameter_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// A terminal v5 resource:action segment is one raw literal. Encoded colons never match.
fn is_admin_action(segment: &str) -> bool {
    segment
        .split_once(':')
        .is_some_and(|(resource, action)| is_action_word(resource) && is_action_word(action))
}

fn is_action_word(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn parameter_value<'p>(raw: &'p str, suffix: &str) -> Option<&'p str> {
    raw.strip_suffix(suffix).filter(|value| is_one_segment_value(value))
}

/// Exactly one well-formed `{name}` with literal text beside it.
fn is_affixed_parameter(segment: &str) -> bool {
    let (Some(open), Some(close)) = (segment.find('{'), segment.find('}')) else {
        return false;
    };
    segment.matches('{').count() == 1
        && segment.matches('}').count() == 1
        && open < close
        && segment.get(open.saturating_add(1)..close).is_some_and(is_parameter_name)
}

/// A raw segment a parameter may bind: non-empty, not a dot segment in any spelling, and with no
/// separator, encoded or not, that would let one value stand for two segments.
fn is_one_segment_value(raw: &str) -> bool {
    !raw.is_empty() && !raw.contains('\\') && !has_encoded_separator(raw) && !is_dot_segment(raw)
}

fn has_encoded_separator(raw: &str) -> bool {
    raw.as_bytes()
        .windows(3)
        .any(|window| matches!(window, [b'%', b'2', b'f' | b'F'] | [b'%', b'5', b'c' | b'C']))
}

/// `.` or `..`, with any dot spelled `%2e` or `%2E`.
fn is_dot_segment(raw: &str) -> bool {
    let mut rest = raw.as_bytes();
    let mut dots = 0_u8;
    while !rest.is_empty() {
        rest = match rest {
            [b'.', tail @ ..] | [b'%', b'2', b'e' | b'E', tail @ ..] => tail,
            _ => return false,
        };
        dots = dots.saturating_add(1);
        if dots > 2 {
            return false;
        }
    }
    dots > 0
}

/// A path template inside a claim: literals, strict `{name}` or opaque `{+name}` segments,
/// and at most one trailing catch-all `{*name}` (ADR-0036, ADR-0040).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathTemplate {
    text: &'static str,
    segments: Box<[Segment]>,
}

impl PathTemplate {
    /// Parses a template.
    ///
    /// A template written with a trailing `/` (`/rustfs/admin/v3/heal/`) ends in an empty literal
    /// segment: it matches a request path with that trailing `/`, and neither the path without it
    /// nor any longer path (ADR-0030). Every other empty segment is refused. A template may end in
    /// one catch-all `{*name}`, which nothing may follow (ADR-0036). `{+name}` accepts one
    /// nonempty raw segment at any position and decodes it as opaque UTF-8 data (ADR-0040).
    /// A final v5 action under `/rustfs/admin/v5/` may follow a literal or a strict parameter.
    ///
    /// # Errors
    ///
    /// The [`TemplateRejection`] naming the first rule the text breaks.
    pub fn parse(text: &'static str) -> Result<Self, TemplateRejection> {
        let Some(rest) = text.strip_prefix('/') else {
            return Err(TemplateRejection::NotAbsolute);
        };
        if rest.is_empty() {
            return Err(TemplateRejection::EmptySegment);
        }
        let mut segments = Vec::new();
        let mut raw = rest.split('/').peekable();
        while let Some(segment) = raw.next() {
            if segment.is_empty() {
                // Only the last segment, after a non-empty one: `/a/b/`, never `/a//b`, `/a//` or `//`.
                if raw.peek().is_some() || segments.is_empty() {
                    return Err(TemplateRejection::EmptySegment);
                }
                segments.push(Segment::Literal(segment));
                continue;
            }
            let action_position = raw.peek().is_none() && text.starts_with("/rustfs/admin/v5/");
            if let Some((inner, suffix)) =
                segment
                    .strip_prefix('{')
                    .and_then(|inner| inner.split_once('}'))
                    .filter(|(_, suffix)| {
                        suffix.is_empty() || (action_position && suffix.strip_prefix(':').is_some_and(is_action_word))
                    })
            {
                let (name, kind) = inner
                    .strip_prefix('*')
                    .map(|name| (name, '*'))
                    .or_else(|| inner.strip_prefix('+').map(|name| (name, '+')))
                    .unwrap_or((inner, ' '));
                if !is_parameter_name(name) {
                    return Err(TemplateRejection::MalformedParameter);
                }
                if !suffix.is_empty() && kind != ' ' {
                    return Err(TemplateRejection::ParameterWithAffix);
                }
                if segments.iter().any(|seen| seen.name() == Some(name)) {
                    return Err(TemplateRejection::DuplicateParameter);
                }
                segments.push(match kind {
                    '+' => Segment::OpaqueParameter(name),
                    '*' if raw.peek().is_some() => return Err(TemplateRejection::CatchAllNotLast),
                    '*' => Segment::CatchAll(name),
                    _ => Segment::Parameter(name, suffix),
                });
                continue;
            }
            if segment.contains(['{', '}']) {
                return Err(if is_affixed_parameter(segment) {
                    TemplateRejection::ParameterWithAffix
                } else {
                    TemplateRejection::MalformedParameter
                });
            }
            if segment == "." || segment == ".." {
                return Err(TemplateRejection::DotSegment);
            }
            let action = action_position && is_admin_action(segment);
            if !action && !segment.bytes().all(is_unreserved) {
                return Err(TemplateRejection::ForbiddenCharacter);
            }
            segments.push(Segment::Literal(segment));
        }
        Ok(Self {
            text,
            segments: segments.into_boxed_slice(),
        })
    }

    /// The template as written.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        self.text
    }

    /// The parameter names, in path order, a catch-all last.
    pub fn parameters(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.segments.iter().filter_map(|segment| segment.name())
    }

    /// The catch-all's name, when the template ends in one (ADR-0036).
    #[must_use]
    pub fn catch_all(&self) -> Option<&'static str> {
        match self.segments.last() {
            Some(Segment::CatchAll(name)) => Some(*name),
            _ => None,
        }
    }

    /// Whether the template starts with the claim's segments as literals, so every path it matches
    /// is inside the claim.
    #[must_use]
    pub fn is_within(&self, claim: &PathClaim) -> bool {
        let mut mine = self.segments.iter();
        claim
            .segments()
            .all(|wanted| matches!(mine.next(), Some(Segment::Literal(literal)) if *literal == wanted))
    }

    /// Walks a raw path against the template without allocating, handing `bind` each binding's
    /// name, raw value and whether to decode it as opaque data: one segment for a parameter, the rest of
    /// the path for a catch-all. `false` when the path does not match.
    fn walk<'p>(&self, raw_path: &'p str, mut bind: impl FnMut(&'static str, &'p str, bool)) -> bool {
        let Some(mut rest) = raw_path.strip_prefix('/') else {
            return false;
        };
        let mut ended = false;
        for segment in self.segments.iter() {
            if let Segment::CatchAll(name) = segment {
                // Whatever is left, which is never nothing: a catch-all matches one byte or more.
                if ended || rest.is_empty() {
                    return false;
                }
                bind(name, rest, true);
                return true;
            }
            if ended {
                return false;
            }
            let value = match rest.split_once('/') {
                Some((value, after)) => {
                    rest = after;
                    value
                }
                None => {
                    ended = true;
                    rest
                }
            };
            match segment {
                Segment::Literal(literal) if value == *literal => {}
                Segment::Parameter(name, suffix) => {
                    let Some(raw) = parameter_value(value, suffix) else {
                        return false;
                    };
                    bind(name, raw, false);
                }
                Segment::OpaqueParameter(name) if !value.is_empty() => bind(name, value, true),
                Segment::Literal(_) | Segment::OpaqueParameter(_) | Segment::CatchAll(_) => return false,
            }
        }
        ended
    }

    /// Whether a raw request path matches, segment for segment. Allocates nothing.
    #[must_use]
    pub fn matches(&self, raw_path: &str) -> bool {
        self.walk(raw_path, |_, _, _| {})
    }

    /// The parameter values of a raw path this template matches, each decoded once.
    ///
    /// # Errors
    ///
    /// [`PathParamError::Mismatch`] when the path does not match, and
    /// [`PathParamError::Invalid`] naming the parameter whose value decodes to something no
    /// handler may be handed: a malformed escape, invalid UTF-8, a separator, a dot segment, or a
    /// control character; for an opaque capture or catch-all, only invalid UTF-8 (ADR-0036, ADR-0040). The value
    /// itself is never part of the error.
    pub fn extract(&self, raw_path: &str) -> Result<PathParams, PathParamError> {
        let mut raw = Vec::new();
        if !self.walk(raw_path, |name, value, opaque| raw.push((name, value, opaque))) {
            return Err(PathParamError::Mismatch);
        }
        let mut values = Vec::with_capacity(raw.len());
        for (name, value, opaque) in raw {
            let decoded = if opaque {
                decode_opaque(value)
            } else {
                decode_parameter(value)
            };
            let value = decoded.map_err(|why| PathParamError::Invalid { name, why })?;
            values.push((name, value.into_boxed_str()));
        }
        Ok(PathParams { values })
    }

    /// The raw, still-encoded value `name` matched in `raw_path` — one segment, or the rest of the
    /// path for a catch-all — or `None` when the path does not match or the template has no such
    /// parameter. For a bound bucket (ADR-0025), whose label must meet the S3 rules undecoded.
    #[must_use]
    pub fn raw_value<'p>(&self, raw_path: &'p str, name: &str) -> Option<&'p str> {
        let mut found = None;
        let matched = self.walk(raw_path, |parameter, value, _| {
            if parameter == name {
                found = Some(value);
            }
        });
        found.filter(|_| matched)
    }

    /// The fixed segments, and whether a catch-all follows them.
    fn fixed(&self) -> (&[Segment], bool) {
        match self.segments.split_last() {
            Some((Segment::CatchAll(_), fixed)) => (fixed, true),
            _ => (&self.segments, false),
        }
    }

    /// A path both templates match, or `None` when no path does.
    ///
    /// Two fixed-length templates meet segment for segment at one length. A catch-all meets a
    /// longer fixed prefix whose extra segments spell at least one byte, and any other catch-all
    /// whose fixed prefix meets its own (ADR-0036).
    pub(super) fn overlap_path(&self, other: &Self) -> Option<String> {
        let (mine, theirs) = (self.fixed(), other.fixed());
        let ((short, short_rest), (long, long_rest)) = if mine.0.len() <= theirs.0.len() {
            (mine, theirs)
        } else {
            (theirs, mine)
        };
        let extra = long.get(short.len()..).unwrap_or_default();
        let fits = match (short_rest, long_rest) {
            (false, false) => extra.is_empty(),
            // The catch-all's prefix is at least as long as the fixed-length template, so none of
            // that template's paths reaches the byte past it that a catch-all needs.
            (false, true) => false,
            // The extra segments are the catch-all's value, which a lone trailing `/` leaves empty.
            (true, false) => !extra.is_empty() && !matches!(extra, [Segment::Literal("")]),
            (true, true) => true,
        };
        if !fits {
            return None;
        }
        let mut path = String::new();
        for (mine, theirs) in short.iter().zip(long) {
            path.push('/');
            let (value, suffix) = meet(*mine, *theirs)?;
            path.push_str(value);
            path.push_str(suffix);
        }
        for segment in extra {
            path.push('/');
            let (value, suffix) = instance(*segment);
            path.push_str(value);
            path.push_str(suffix);
        }
        if long_rest {
            path.push_str("/p");
        }
        Some(path)
    }

    /// Whether every path this template matches is matched by `other` too.
    pub(super) fn refines(&self, other: &Self) -> bool {
        let ((mine, my_rest), (theirs, their_rest)) = (self.fixed(), other.fixed());
        let prefix_within = || mine.iter().zip(theirs).all(|(mine, theirs)| within(*mine, *theirs));
        match (my_rest, their_rest) {
            (false, false) => mine.len() == theirs.len() && prefix_within(),
            // A catch-all takes paths of every length; no fixed-length template takes them all.
            (true, false) => false,
            // Every path of mine continues past the other's prefix by at least one byte, unless all
            // that continues it is a trailing `/`.
            (false, true) => {
                mine.len() > theirs.len() && prefix_within() && !matches!(mine.get(theirs.len()..), Some([Segment::Literal("")]))
            }
            (true, true) => mine.len() >= theirs.len() && prefix_within(),
        }
    }
}

/// One raw segment both segments match, or `None` when none does. Fixed segments only.
fn meet(mine: Segment, theirs: Segment) -> Option<(&'static str, &'static str)> {
    match (mine, theirs) {
        (Segment::Literal(value), parameter) | (parameter, Segment::Literal(value)) => {
            within(Segment::Literal(value), parameter).then_some((value, ""))
        }
        (Segment::Parameter(_, a), Segment::Parameter(_, b)) if a.is_empty() || a == b => Some(("p", b)),
        (Segment::Parameter(_, a), Segment::Parameter(_, "")) => Some(("p", a)),
        (Segment::Parameter(_, suffix), Segment::OpaqueParameter(_))
        | (Segment::OpaqueParameter(_), Segment::Parameter(_, suffix)) => Some(("p", suffix)),
        (Segment::OpaqueParameter(_), Segment::OpaqueParameter(_)) => Some(("p", "")),
        _ => None,
    }
}

/// Whether every raw segment `mine` matches, `theirs` matches too. Fixed segments only.
fn within(mine: Segment, theirs: Segment) -> bool {
    match (mine, theirs) {
        (Segment::Literal(value), Segment::Parameter(_, suffix)) => parameter_value(value, suffix).is_some(),
        (Segment::Literal(value), Segment::OpaqueParameter(_)) => !value.is_empty(),
        (Segment::Parameter(_, a), Segment::Parameter(_, b)) => b.is_empty() || a == b,
        (Segment::Parameter(..) | Segment::OpaqueParameter(_), Segment::OpaqueParameter(_)) => true,
        (Segment::Literal(a), Segment::Literal(b)) => a == b,
        _ => false,
    }
}

/// One raw segment a fixed segment matches.
fn instance(segment: Segment) -> (&'static str, &'static str) {
    match segment {
        Segment::Literal(literal) => (literal, ""),
        Segment::Parameter(_, suffix) => ("p", suffix),
        Segment::OpaqueParameter(_) | Segment::CatchAll(_) => ("p", ""),
    }
}

// ── the values ───────────────────────────────────────────────────────────────────────────────

/// Why a path parameter could not be produced or read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathParamError {
    /// The path does not match the template.
    Mismatch,
    /// The value of this parameter decodes to something no handler may be handed.
    Invalid {
        /// The parameter.
        name: &'static str,
        /// Why, as a constant: the value is never echoed.
        why: &'static str,
    },
    /// The template has no parameter of this name.
    Missing {
        /// The name asked for.
        name: &'static str,
    },
    /// The value does not parse as the type asked for.
    Unparsable {
        /// The parameter.
        name: &'static str,
    },
}

impl PathParamError {
    /// The parameter the error is about, when it is about one.
    #[must_use]
    pub const fn name(&self) -> Option<&'static str> {
        match self {
            Self::Mismatch => None,
            Self::Invalid { name, .. } | Self::Missing { name } | Self::Unparsable { name } => Some(name),
        }
    }

    /// Why, as a compile-time constant that never carries the value.
    #[must_use]
    pub const fn message(&self) -> &'static str {
        match self {
            Self::Mismatch => "the path does not match the template",
            Self::Invalid { why, .. } => why,
            Self::Missing { .. } => "the template has no path parameter of this name",
            Self::Unparsable { .. } => "the path parameter does not parse as the type asked for",
        }
    }
}

impl fmt::Display for PathParamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "path parameter {name}: {}", self.message()),
            None => f.write_str(self.message()),
        }
    }
}

impl std::error::Error for PathParamError {}

/// The values a matched template bound, decoded once, in path order.
///
/// Only [`PathTemplate::extract`] produces a non-empty one, so a handler cannot be handed a value
/// the template did not match:
///
/// ```compile_fail,E0451
/// use rustfs_gateway_core::route::PathParams;
/// let forged = PathParams { values: Vec::new() };
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathParams {
    values: Vec<(&'static str, Box<str>)>,
}

impl PathParams {
    /// No values: every request outside a claim, and every claimed row with no parameter.
    #[must_use]
    pub const fn none() -> Self {
        Self { values: Vec::new() }
    }

    /// The decoded value of one parameter.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .map(|(_, value)| &**value)
    }

    /// The value of one parameter, parsed as `T`.
    ///
    /// # Errors
    ///
    /// [`PathParamError::Missing`] when the template has no such parameter, and
    /// [`PathParamError::Unparsable`] when the value does not parse.
    pub fn parse<T: FromStr>(&self, name: &'static str) -> Result<T, PathParamError> {
        let value = self.get(name).ok_or(PathParamError::Missing { name })?;
        value.parse().map_err(|_| PathParamError::Unparsable { name })
    }

    /// Every value, in path order.
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.values.iter().map(|(name, value)| (*name, &**value))
    }

    /// How many parameters were bound.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Whether none was.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

#[cfg(test)]
#[path = "tests/claim.rs"]
mod tests;
