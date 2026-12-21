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

//! The writer every generated encoder writes an S3 response body through.
//!
//! Responsible for: the declaration, elements, attributes, escaping, and the two decisions that
//! are not free — whether an empty member is written as a paired element or not written at all,
//! and whether a text node's double quotes are escaped.
//! NOT responsible for: knowing which members exist, in what order, or under what names. Every
//! one of those is IR data the generated encoder supplies.
//! Upstream: nothing. Downstream: `rustfs-gateway-core`'s generated codecs.
//!
//! # Why there is no pretty-printing and no self-closing form
//!
//! S3 writes one line with no whitespace between elements, and writes an empty element as
//! `<X></X>` rather than `<X/>`. Both are observable: a conformance case that pins a body byte for
//! byte fails on either. So neither is an option this writer offers — an option is a thing a
//! caller can get wrong.
//!
//! # Why every text node escapes both quotes
//!
//! A `"` and a `'` are legal unescaped in XML character data, so escaping them is a choice, and
//! S3's choice is observable: its serializer writes `&quot;` and `&apos;` in every text node, not
//! only in an entity tag. An anonymous ListObjectsV2 against a public AWS Open Data bucket
//! (<https://unidata-nexrad-level2.s3.amazonaws.com/?list-type=2&max-keys=1&prefix=a%22b%27c%3Cd%3Ee%26f>,
//! recorded on rustfs/gateway#13) echoes the prefix `a"b'c<d>e&f` as
//! `<Prefix>a&quot;b&apos;c&lt;d&gt;e&amp;f</Prefix>`, and a listing of the same bucket carries
//! `<ETag>&quot;…&quot;</ETag>` and `<Delimiter>&quot;</Delimiter>`. One escaping for every text
//! node is also what a client can rely on: every XML parser reads both spellings as the same
//! character, so matching S3's bytes costs no client anything. The one exception is the legacy
//! RustFS layout ([`XmlWriter::legacy_layout`]): legacy RustFS writes an entity tag's quotes as
//! they are, so [`XmlWriter::entity_tag_element`] does too there, and every other text node keeps
//! both quotes escaped, as legacy RustFS escapes them.

use core::fmt::Write as _;
use core::ops::Range;

use quick_xml::Reader;
use quick_xml::events::Event;

use crate::chars::{UNREPRESENTABLE, is_xml_char};

/// The XML declaration S3 puts at the head of every response body.
pub const DECLARATION: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";

/// [`DECLARATION`] without its line end: the declaration legacy RustFS writes, the root element
/// straight after it ([`XmlWriter::legacy_layout`]).
pub const COMPACT_DECLARATION: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";

/// The S3 namespace written on a response root.
pub const S3_XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

/// Builds one XML document.
///
/// Element nesting is tracked so that `close` cannot close the wrong element by accident: it
/// closes whatever `open` last opened, and the name is remembered rather than repeated.
#[derive(Debug, Default)]
pub struct XmlWriter {
    out: String,
    // The opening name precedes its children, so reordering those children cannot
    // invalidate its byte range. Ancestors are reordered only after it closes.
    open: Vec<Range<usize>>,
    /// Whether this document is written in legacy RustFS's layout ([`XmlWriter::legacy_layout`]).
    legacy: bool,
    // Only a legacy document that requests child ordering needs scratch space.
    ordering: Option<Box<ChildOrdering>>,
}

#[derive(Debug, Default)]
struct ChildOrdering {
    /// The open elements whose children are written in a declared order, innermost last.
    orders: Vec<ChildOrder>,
    // Each open order owns a suffix while it is innermost. Closing it releases
    // that suffix and keeps both buffers for the next sibling.
    children: Vec<(usize, Range<usize>)>,
    arranged: String,
}

/// One open element whose children are rearranged into a declared order when it closes.
#[derive(Debug)]
struct ChildOrder {
    /// How many elements were open, this one included, when the order was declared.
    depth: usize,
    /// The child element names, in the order they are written.
    names: &'static [&'static str],
    /// First entry in the writer's child buffer belonging to this order.
    first_child: usize,
}

impl XmlWriter {
    /// A writer with the XML declaration already written.
    #[must_use]
    pub fn document() -> Self {
        Self {
            out: String::from(DECLARATION),
            ..Self::default()
        }
    }

    /// Writes this document in the layout legacy RustFS writes its answers in, or not: the XML
    /// declaration with no line end after it, and each element's children in the order
    /// [`Self::order_children`] declares for it. Off by default, where the declaration ends with a
    /// line end, as AWS writes it, and children keep the order they are written in.
    ///
    /// Decided before the root is opened; once anything follows the declaration the layout is
    /// fixed, and a later call changes nothing.
    pub fn legacy_layout(&mut self, on: bool) {
        if !self.open.is_empty() || self.out.len() > DECLARATION.len() {
            return;
        }
        self.legacy = on;
        if self.out == DECLARATION || self.out == COMPACT_DECLARATION {
            self.out.clear();
            self.out.push_str(if on { COMPACT_DECLARATION } else { DECLARATION });
        }
    }

    /// Declares the order the children of the element open now are written in, by name: when it
    /// closes they are rearranged so that every child named earlier in `names` comes before every
    /// child named later, keeping the order they were written in among children of one name, and
    /// every child `names` does not list after all of them. Honoured only under
    /// [`Self::legacy_layout`]; otherwise, and with no element open, it changes nothing.
    pub fn order_children(&mut self, names: &'static [&'static str]) {
        if !self.legacy || self.open.is_empty() {
            return;
        }
        let ordering = self.ordering.get_or_insert_default();
        let depth = self.open.len();
        if let Some(order) = ordering.orders.last_mut()
            && order.depth == depth
        {
            ordering.children.truncate(order.first_child);
            order.names = names;
            return;
        }
        ordering.orders.push(ChildOrder {
            depth,
            names,
            first_child: ordering.children.len(),
        });
    }

    /// Records that a child named `name` starts here, when the element open now orders its children.
    #[inline]
    fn child_starts(&mut self, name: &str) {
        let depth = self.open.len();
        let Some(ordering) = self.ordering.as_mut() else {
            return;
        };
        let start = self.out.len();
        if let Some(order) = ordering.orders.last()
            && order.depth == depth
        {
            let rank = order
                .names
                .iter()
                .position(|listed| *listed == name)
                .unwrap_or(order.names.len());
            // Adjacent children of equal rank move together, including unranked
            // siblings. Never fold the first child into its parent's last run.
            if ordering.children.len() > order.first_child && ordering.children.last().is_some_and(|(last, _)| *last == rank) {
                return;
            }
            ordering.children.push((rank, start..start));
        }
    }

    /// Rearranges the children of the element about to close, when it orders them.
    fn arrange_children(&mut self) {
        let depth = self.open.len();
        let Some(ordering) = self.ordering.as_mut() else {
            return;
        };
        let Some(order) = ordering.orders.pop_if(|order| order.depth == depth) else {
            return;
        };
        let children = &mut ordering.children[order.first_child..];
        if !children.is_sorted_by_key(|(rank, _)| *rank) {
            // Every start was recorded at the end of the UTF-8 output. Nested
            // reordering preserves the length, so these are still byte boundaries.
            let mut first = self.out.len();
            for (_, range) in children.iter_mut().rev() {
                range.end = first;
                first = range.start;
            }
            // The original offset breaks ties so repeated children stay in wire order.
            children.sort_unstable_by_key(|(rank, range)| (*rank, range.start));
            let scratch = &mut ordering.arranged;
            scratch.clear();
            let len = self.out.len() - first;
            // Keep small rows on the reusable scratch path. Otherwise a long
            // key can trigger a separate search and shift for every row.
            // For a large page, move the dominant run of rows just once by
            // replacing its prefix instead of buffering the entire page.
            if len > 4096
                && len > scratch.capacity()
                && let Some((_, rows)) = children.iter().find(|(_, range)| range.len() > len / 2)
            {
                scratch.reserve(len - rows.len());
                let mut split = 0;
                for (_, range) in children.iter() {
                    if range == rows {
                        split = scratch.len();
                    } else {
                        scratch.push_str(&self.out[range.clone()]);
                    }
                }
                self.out.truncate(rows.end);
                self.out.replace_range(first..rows.start, &scratch[..split]);
                self.out.push_str(&scratch[split..]);
            } else {
                scratch.reserve(len);
                for (_, range) in children {
                    scratch.push_str(&self.out[range.clone()]);
                }
                self.out.truncate(first);
                self.out.push_str(scratch);
            }
        }
        ordering.children.truncate(order.first_child);
    }

    /// Whether this document is written in legacy RustFS's layout ([`Self::legacy_layout`]): an
    /// encoder then writes no element for a list whose presence it carries and that is not set, as
    /// legacy RustFS writes none.
    #[must_use]
    pub const fn writes_legacy_layout(&self) -> bool {
        self.legacy
    }

    /// Writes an entity-tag element. Under [`Self::legacy_layout`] the tag's double quotes are
    /// written as they are, as legacy RustFS writes an entity tag, and everything else is escaped
    /// as element text; otherwise it is [`Self::element`], quotes escaped as in every other text
    /// node.
    pub fn entity_tag_element(&mut self, name: &str, text: &str) {
        self.child_starts(name);
        self.out.push('<');
        self.out.push_str(name);
        self.out.push('>');
        escape_entity_tag(text, self.legacy, &mut self.out);
        self.out.push_str("</");
        self.out.push_str(name);
        self.out.push('>');
    }

    /// [`Self::entity_tag_element`], only when the text is non-empty.
    pub fn entity_tag_element_if_present(&mut self, name: &str, text: &str) {
        if !text.is_empty() {
            self.entity_tag_element(name, text);
        }
    }

    /// A writer with no declaration, for a fragment.
    #[must_use]
    pub fn fragment() -> Self {
        Self::default()
    }

    /// Opens an element, optionally carrying the S3 namespace.
    pub fn open(&mut self, name: &str, xmlns: Option<&str>) {
        self.start_element(name);
        if let Some(namespace) = xmlns {
            self.out.push_str(" xmlns=\"");
            escape_attribute(namespace, &mut self.out);
            self.out.push('"');
        }
        self.out.push('>');
    }

    /// Opens an element with attributes.
    pub fn open_with(&mut self, name: &str, attributes: &[(&str, &str)]) {
        self.start_element(name);
        for (attribute, value) in attributes {
            self.out.push(' ');
            self.out.push_str(attribute);
            self.out.push_str("=\"");
            escape_attribute(value, &mut self.out);
            self.out.push('"');
        }
        self.out.push('>');
    }

    fn start_element(&mut self, name: &str) {
        self.child_starts(name);
        self.out.push('<');
        let start = self.out.len();
        self.out.push_str(name);
        self.open.push(start..self.out.len());
    }

    /// Closes the most recently opened element. A close with nothing open writes nothing.
    pub fn close(&mut self) {
        self.arrange_children();
        let Some(name) = self.open.pop() else {
            return;
        };
        self.out.push_str("</");
        self.out.extend_from_within(name);
        self.out.push('>');
    }

    /// Writes a complete element with text content, escaped.
    pub fn element(&mut self, name: &str, text: &str) {
        self.write_element(name, |out| escape_text(text, out));
    }

    fn write_element(&mut self, name: &str, content: impl FnOnce(&mut String)) {
        self.child_starts(name);
        self.out.push('<');
        self.out.push_str(name);
        self.out.push('>');
        content(&mut self.out);
        self.out.push_str("</");
        self.out.push_str(name);
        self.out.push('>');
    }

    /// Writes a persisted scalar without replacing characters the legacy reader preserves.
    ///
    /// Legacy-compat (rustfs/backlog#2734): persisted Acceleration and Tagging escape the five
    /// XML entity characters and CR, retaining every other UTF-8 scalar, including XML-forbidden
    /// characters. Only these persistence callers opt in; wire encoders use [`Self::element`].
    pub fn legacy_persistence_element(&mut self, name: &str, text: &str) {
        self.open(name, None);
        for character in text.chars() {
            match character {
                '&' => self.out.push_str("&amp;"),
                '<' => self.out.push_str("&lt;"),
                '>' => self.out.push_str("&gt;"),
                '"' => self.out.push_str("&quot;"),
                '\'' => self.out.push_str("&apos;"),
                '\r' => self.out.push_str("&#13;"),
                other => self.out.push(other),
            }
        }
        self.close();
    }

    /// Writes escaped text into the element that is currently open.
    ///
    /// The unwrapped-output form needs it: there the single body member *is* the root, so its text
    /// is written between an `open` and a `close` rather than by [`Self::element`].
    pub fn text(&mut self, text: &str) {
        escape_text(text, &mut self.out);
    }

    /// Writes an element only when the text is non-empty.
    ///
    /// The other half of the IR's `empty_value_policy`; the `emit` half is [`Self::element`] with
    /// an empty string, which writes `<X></X>`.
    pub fn element_if_present(&mut self, name: &str, text: &str) {
        if !text.is_empty() {
            self.element(name, text);
        }
    }

    /// Writes an element holding a decimal integer.
    pub fn element_i64(&mut self, name: &str, value: i64) {
        self.write_element(name, |out| {
            let _ = write!(out, "{value}");
        });
    }

    /// Writes an element holding `true` or `false`.
    pub fn element_bool(&mut self, name: &str, value: bool) {
        self.element(name, if value { "true" } else { "false" });
    }

    /// How many bytes have been written so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.out.len()
    }

    /// Whether nothing has been written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.out.is_empty()
    }

    /// Appends one independently validated element fragment.
    ///
    /// Runtime extension vtables encode into a scratch writer first. Parsing the finished fragment
    /// here prevents a faulty extension from injecting an unbalanced close into its static parent.
    ///
    /// # Errors
    ///
    /// [`crate::XmlError`] when `fragment` is not one bounded, well-formed XML element,
    /// or carries a document declaration that cannot appear inside its parent.
    pub fn append_fragment(&mut self, fragment: &str) -> Result<(), crate::XmlError> {
        crate::parse(fragment.as_bytes())?;
        // Document parsing permits a prolog; an appended child cannot carry one. Read events
        // rather than searching bytes, because declaration-looking CDATA is ordinary content.
        let mut reader = Reader::from_str(fragment);
        loop {
            match reader.read_event() {
                Ok(Event::Decl(_)) | Err(_) => return Err(crate::XmlError::Malformed),
                Ok(Event::PI(instruction)) if instruction.target().eq_ignore_ascii_case("xml") => {
                    return Err(crate::XmlError::Malformed);
                }
                Ok(Event::Eof) => break,
                Ok(_) => {}
            }
        }
        // A fragment's element is a child like any other; its name is not read back, so it ranks
        // after every child an order names.
        self.child_starts("");
        self.out.push_str(fragment);
        Ok(())
    }

    /// Finishes the document, closing anything still open.
    ///
    /// Closing rather than refusing: an encoder that returns early on an error path would
    /// otherwise produce a truncated document, and a truncated document is the one failure a
    /// client cannot distinguish from a dropped connection.
    #[must_use]
    pub fn finish(mut self) -> String {
        while !self.open.is_empty() {
            self.close();
        }
        self.out
    }
}

/// Removes the leading [`DECLARATION`], if the bytes open with exactly it.
///
/// For the response whose head is committed before its outcome is known: the declaration goes out
/// with the head, so the document that follows must not carry a second one — and a second `<?xml …?>`
/// in the middle of a body is not something a parser recovers from, it is a syntax error reported
/// instead of the outcome the body was carrying.
///
/// Exact-prefix only, and deliberately not a "skip any prolog" scanner: this crate wrote the bytes
/// it is asked to trim, so the one form it emits is the one form worth recognising. Anything else is
/// left alone rather than guessed at, because trimming the wrong prefix truncates a document.
#[must_use]
pub fn strip_declaration(document: &[u8]) -> &[u8] {
    match document.strip_prefix(DECLARATION.as_bytes()) {
        Some(rest) => rest,
        None => document,
    }
}

/// Removes the leading [`COMPACT_DECLARATION`] a [`XmlWriter::legacy_layout`] document opens with,
/// if the bytes open with exactly it; [`strip_declaration`] for the other layout.
///
/// A separate function rather than a second form [`strip_declaration`] accepts: a caller names the
/// layout it wrote, and the default layout's trimming stays exactly the one form it always was. The
/// default declaration opens with the same bytes and then a line end; it is not this form, and is
/// left alone.
#[must_use]
pub fn strip_compact_declaration(document: &[u8]) -> &[u8] {
    match document.strip_prefix(COMPACT_DECLARATION.as_bytes()) {
        Some(rest) if !rest.starts_with(b"\n") => rest,
        _ => document,
    }
}

/// Escapes element text.
///
/// The five characters XML predefines an entity for, plus a carriage return. `\r` is escaped
/// because an XML parser normalises a literal one to `\n` on the way in, so a value containing one
/// would not survive a round trip — and object keys and user metadata do contain them. Both quotes
/// are escaped because S3 escapes them in every text node; see the module documentation.
pub fn escape_text(text: &str, out: &mut String) {
    let run = plain_text_run(text);
    if run == text.len() {
        out.push_str(text);
    } else {
        escape_text_runs(text, run, out);
    }
}

fn escape_text_runs(mut text: &str, mut run: usize, out: &mut String) {
    loop {
        let (plain, rest) = text.split_at(run);
        if run != 0 {
            out.push_str(plain);
        }
        // Noncharacters need replacement. Finish in one pass rather than
        // searching the same tail again for every noncharacter.
        if rest.len() <= 8 || !rest.as_bytes()[0].is_ascii() {
            escape_text_chars(rest, out);
            return;
        }
        let (edit, tail) = rest.split_at(1);
        escape_text_chars(edit, out);
        text = tail;
        run = plain_text_run(text);
        if run == text.len() {
            out.push_str(text);
            return;
        }
        // Resume only after a plain run. Dense edits stay in a single scalar pass.
        if run < 8 {
            if let Some((edits, plain, rest)) = split_edit_cluster(text, run) {
                escape_text_chars(edits, out);
                out.push_str(plain);
                text = rest;
                if text.len() >= 32 {
                    // The next byte is already known to need escaping.
                    run = 0;
                    continue;
                }
            }
            escape_text_chars(text, out);
            return;
        }
    }
}

// The next edit is within eight bytes. Look for one more plain run after this
// cluster, but keep short or densely escaped tails on the scalar path.
fn split_edit_cluster(text: &str, run: usize) -> Option<(&str, &str, &str)> {
    if text.len() >= 32 && text.as_bytes()[run].is_ascii() {
        let (edits, suffix) = text.split_at(text.floor_char_boundary(8));
        let (plain, rest) = suffix.split_at(plain_text_run(suffix));
        if plain.len() >= 8 {
            return Some((edits, plain, rest));
        }
    }
    None
}

#[cfg(test)]
fn can_copy_text(text: &str) -> bool {
    plain_text_run(text) == text.len()
}

fn plain_text_run(text: &str) -> usize {
    // A Rust string cannot contain surrogates. Of the scalars starting with
    // 0xEF only U+FFFE and U+FFFF need replacing. Keep fullwidth punctuation
    // on the bulk copy path without searching ordinary keys for either one.
    const EDIT: u8 = 1;
    const CHECK_NONCHARACTERS: u8 = 2;
    // Keep the chunk's byte tests independent so the compiler can vectorize
    // them. Use the table for up to seven trailing bytes and to locate the first edit.
    const fn flags_for(b: u8) -> u8 {
        let edit = (b < b' ') | (b == b'&') | (b == b'<') | (b == b'>') | (b == b'"') | (b == b'\'');
        (edit as u8) | (((b == 0xef) as u8) << 1)
    }
    const FLAGS: [u8; 256] = {
        let mut table = [0; 256];
        let mut b = 0u8;
        while b <= b'>' {
            table[b as usize] = flags_for(b);
            b += 1;
        }
        table[0xef] = CHECK_NONCHARACTERS;
        table
    };
    let (chunks, tail) = text.as_bytes().as_chunks::<16>();
    let mut flags = 0;
    let mut start = 0;
    for chunk in chunks {
        flags |= chunk.iter().fold(0, |mask, &b| mask | flags_for(b));
        if flags & EDIT != 0 {
            break;
        }
        start += chunk.len();
    }
    if flags & EDIT == 0 {
        let mut rest = tail;
        if let Some((chunk, end)) = tail.split_first_chunk::<8>() {
            flags |= chunk.iter().fold(0, |mask, &b| mask | flags_for(b));
            rest = end;
        }
        for &b in rest {
            flags |= FLAGS[usize::from(b)];
        }
    }
    // EDIT only marks ASCII bytes, so the first one always starts a character.
    if flags == 0 {
        return text.len();
    }
    let end = if flags & EDIT == 0 {
        text.len()
    } else {
        start
            + text.as_bytes()[start..]
                .iter()
                .take_while(|&&b| FLAGS[usize::from(b)] & EDIT == 0)
                .count()
    };
    if flags & CHECK_NONCHARACTERS != 0 && (text[..end].contains('\u{fffe}') || text[..end].contains('\u{ffff}')) {
        return text[..end].find(['\u{fffe}', '\u{ffff}']).unwrap_or(0);
    }
    end
}

fn plain_quoted_tag(text: &str) -> bool {
    text.strip_prefix('"')
        .and_then(|tag| tag.strip_suffix('"'))
        .is_some_and(|tag| plain_text_run(tag) == tag.len())
}

// A quoted digest starts with a character that forces the generic text writer
// onto its slow path. Escape the quotes separately so the digest stays a slice.
fn escape_entity_tag(text: &str, legacy: bool, out: &mut String) {
    if legacy && plain_quoted_tag(text) {
        out.push_str(text);
    } else if legacy {
        for (index, part) in text.split('"').enumerate() {
            if index > 0 {
                out.push('"');
            }
            escape_text(part, out);
        }
    } else if let Some(tag) = text.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
        out.push_str("&quot;");
        escape_text(tag, out);
        out.push_str("&quot;");
    } else {
        escape_text(text, out);
    }
}

fn escape_text_chars(text: &str, out: &mut String) {
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(representable(other)),
        }
    }
}

/// Escapes an attribute value: everything [`escape_text`] escapes, plus the line feed and tab an
/// attribute-value normalisation would otherwise collapse into spaces.
pub fn escape_attribute(value: &str, out: &mut String) {
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\r' => out.push_str("&#13;"),
            '\n' => out.push_str("&#10;"),
            '\t' => out.push_str("&#9;"),
            other => out.push(representable(other)),
        }
    }
}

/// The character itself, unless XML 1.0 cannot represent it at all.
///
/// The two escaping passes above answer "how is this character spelled"; this answers the prior
/// question of whether it has a spelling. A character that does not is replaced by
/// [`UNREPRESENTABLE`] rather than written raw, because writing it raw produces a document that is
/// not well-formed — and a client's parser rejects the whole document, so one such character in
/// one member hides every other value in the response behind a syntax error.
///
/// This is the writer half of one predicate. [`crate::read`] refuses a *request* carrying such a
/// character, so no caller-supplied value reaches this function; what does reach it is a value a
/// backend already holds, which the gateway did not choose and cannot refuse without hiding the
/// siblings. The listing path never reaches it either: a stored key that fails the predicate is
/// percent-encoded before it is escaped (`ObjectKey::needs_url_encoding`, `c-list-0035`).
fn representable(character: char) -> char {
    if is_xml_char(character) { character } else { UNREPRESENTABLE }
}

#[cfg(test)]
mod text_tests;

#[test]
fn plain_multilingual_keys_can_be_copied_without_skipping_xml_edits() {
    for key in ["\u{e9}/2026", "\u{56fe}\u{7247}/2026", "archive/\u{1f980}.xml"] {
        assert!(can_copy_text(key), "plain key should stay a slice: {key:?}");
    }
    for ch in ['&', '<', '>', '"', '\'', '\r', '\0', '\u{1f}', '\u{fffe}', '\u{ffff}'] {
        let key = format!("\u{56fe}\u{7247}/{ch}archive");
        assert!(!can_copy_text(&key), "must escape or replace {ch:?}");
    }
}

#[test]
fn fullwidth_keys_do_not_need_a_character_at_a_time() {
    for ch in (0xf000..=0xffff).filter_map(char::from_u32) {
        let key = format!("archive/{ch}/photo");
        assert_eq!(can_copy_text(&key), is_xml_char(ch), "character {ch:?}");
    }
}

#[test]
fn fullwidth_punctuation_cannot_hide_an_edit_in_another_chunk_or_the_tail() {
    for offset in 0..16 {
        let prefix = "a".repeat(offset);
        for edit in ['&', '"', '\r', '\0', '\u{fffe}', '\u{ffff}'] {
            for text in [format!("{prefix}\u{ff0c}{edit}"), format!("{edit}{prefix}\u{ff0c}")] {
                assert!(!can_copy_text(&text), "must edit {text:?}");
                let mut expected = String::new();
                escape_text_chars(&text, &mut expected);
                let mut actual = String::new();
                escape_text(&text, &mut actual);
                assert_eq!(actual, expected);
            }
        }
    }
}

#[test]
fn plain_text_fast_path_never_skips_an_escape_or_replacement() {
    for ch in (0..=127)
        .map(char::from)
        .chain(['é', '\u{4e2d}', '🦀', '\u{fffe}', '\u{ffff}'])
    {
        let text = format!("photos/2026/{ch}.jpg");
        let mut actual = String::from("<Key>");
        escape_text(&text, &mut actual);
        let mut expected = String::from("<Key>");
        escape_text_chars(&text, &mut expected);
        assert_eq!(actual, expected, "character {ch:?}");
    }
}

#[test]
fn entity_tags_only_leave_quotes_literal_in_the_legacy_layout() {
    let check = |tag: &str| {
        let mut escaped = String::new();
        escape_text_chars(tag, &mut escaped);
        let mut actual = String::new();
        escape_entity_tag(tag, false, &mut actual);
        assert_eq!(actual, escaped, "default tag {tag:?}");
        actual.clear();
        escape_entity_tag(tag, true, &mut actual);
        assert_eq!(actual, escaped.replace("&quot;", "\""), "legacy tag {tag:?}");
    };
    for tag in ["", "bare", "\"", "\"\"", "\"left", "right\"", "W/\"weak\""] {
        check(tag);
    }
    for ch in (0..=127)
        .map(char::from)
        .chain(['é', '\u{4e2d}', '🦀', '\u{fffe}', '\u{ffff}'])
    {
        check(&format!("\"a{ch}b\""));
    }
}

#[test]
fn escaped_text_preserves_every_position_across_full_chunks_and_tails() {
    for position in 0..48 {
        let prefix = "x".repeat(position);
        for ch in (0..=127)
            .map(char::from)
            .chain(['é', '\u{4e2d}', '🦀', '\u{fffe}', '\u{ffff}'])
        {
            // Check both a trailing byte and the same byte inside a full chunk.
            for suffix in ["", "abcdefghijklmnop"] {
                let text = format!("{prefix}{ch}{suffix}");
                let mut expected = String::from("<Key>");
                escape_text_chars(&text, &mut expected);
                let mut actual = String::from("<Key>");
                escape_text(&text, &mut actual);
                assert_eq!(actual, expected, "character {ch:?} at {position}");
            }
        }
    }
}

mod object_rows;

#[cfg(test)]
mod order_tests;

#[test]
fn only_plain_quoted_entity_tags_can_be_copied_whole() {
    for tag in [r#""""#, r#""0123456789abcdef0123456789abcdef-2""#, "\"\u{5546}\u{54c1}\""] {
        assert!(plain_quoted_tag(tag), "{tag:?}");
    }
    for tag in [
        "",
        "bare",
        "\"",
        "W/\"tag\"",
        "\"a&b\"",
        "\"a\rb\"",
        "\"a\u{ffff}b\"",
        "\"a\"b\"",
    ] {
        assert!(!plain_quoted_tag(tag), "{tag:?}");
    }
}
