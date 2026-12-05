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

//! A structural comparison of two S3 XML documents, so one difference is named by its element
//! path instead of hiding every difference after the first differing byte.
//!
//! Responsible for: reading the small XML subset S3 answers use (elements, attributes, text; no
//! DTD, no comments, no CDATA) into a tree that keeps what a byte comparison would see — raw
//! attribute text, raw (still escaped) text, and whether an empty element was written `<X/>` or
//! `<X></X>` — and listing, per element path, the differences in attributes, spelling, child
//! order, child presence and text.
//! NOT responsible for: the byte comparison, which `encode.rs` still runs; a document this reader
//! refuses is compared as bytes only.
//! Upstream: `encode.rs`. Downstream: `encode.rs`.

/// XML 1.0 Fifth Edition `Char` production (`https://www.w3.org/TR/xml/#charsets`).
///
/// Rust `char` already excludes UTF-16 surrogates (`U+D800..=U+DFFF`) and scalars above
/// `U+10FFFF`. This rejects C0 control characters other than HT/LF/CR and the noncharacters
/// `U+FFFE` and `U+FFFF`.
pub(crate) fn is_xml_1_0_char(character: char) -> bool {
    matches!(
        character,
        '\u{09}' | '\u{0A}' | '\u{0D}' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}'
    )
}

/// Validates that every numeric character reference (`&#...;` / `&#x...;`) in `text` is well
/// formed and decodes to a valid XML 1.0 `Char`.
fn has_valid_xml_char_refs(text: &str) -> bool {
    let mut rest = text;
    while let Some(start) = rest.find("&#") {
        let after = &rest[start + 2..];
        let Some(end) = after.find(';') else {
            return false;
        };
        let digits = &after[..end];
        let code = if let Some(hex) = digits.strip_prefix('x') {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return false;
            }
            u32::from_str_radix(hex, 16).ok()
        } else {
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            digits.parse::<u32>().ok()
        };
        if !code.and_then(char::from_u32).is_some_and(is_xml_1_0_char) {
            return false;
        }
        rest = &after[end + 1..];
    }
    true
}

/// One element as written.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Element {
    pub(crate) name: String,
    /// Attributes in the order written, values raw.
    attributes: Vec<(String, String)>,
    /// Written `<X/>`.
    self_closing: bool,
    pub(crate) children: Vec<Element>,
    /// The text directly inside, raw — for an element with children, whatever sits between them.
    pub(crate) text: String,
}

/// One structural difference, at a path such as `ListBucketResult/Contents[1]/ETag`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum XmlDifference {
    /// The same children in another order: both orders, comma-joined.
    Order { path: String, gateway: String, s3s: String },
    /// Anything else at `path`: attributes, spelling, presence or text, rendered.
    Element { path: String, gateway: String, s3s: String },
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Reader<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    fn skip_whitespace(&mut self) {
        let skipped = self.rest().len() - self.rest().trim_start().len();
        self.at += skipped;
    }

    fn element(&mut self) -> Option<Element> {
        self.skip_whitespace();
        let rest = self.rest();
        if !rest.starts_with('<') || rest.starts_with("</") || rest.starts_with("<!") || rest.starts_with("<?") {
            return None;
        }
        let end = rest.find('>')?;
        let tag = &rest[1..end];
        let (tag, self_closing) = match tag.strip_suffix('/') {
            Some(tag) => (tag.trim_end(), true),
            None => (tag, false),
        };
        let (name, mut attribute_text) = tag.split_once(char::is_whitespace).unwrap_or((tag, ""));
        let mut attributes = Vec::new();
        loop {
            attribute_text = attribute_text.trim_start();
            if attribute_text.is_empty() {
                break;
            }
            let (key, value_part) = attribute_text.split_once('=')?;
            let value_part = value_part.strip_prefix('"')?;
            let close = value_part.find('"')?;
            let value = &value_part[..close];
            if !has_valid_xml_char_refs(value) {
                return None;
            }
            attributes.push((key.trim().to_owned(), value.to_owned()));
            attribute_text = &value_part[close + 1..];
        }
        self.at += end + 1;
        let mut element = Element {
            name: name.to_owned(),
            attributes,
            self_closing,
            children: Vec::new(),
            text: String::new(),
        };
        if self_closing {
            return Some(element);
        }
        let close = format!("</{name}>");
        loop {
            let rest = self.rest();
            if rest.starts_with(&close) {
                self.at += close.len();
                return Some(element);
            }
            if rest.starts_with('<') && !rest.starts_with("</") {
                element.children.push(self.element()?);
                continue;
            }
            let next = rest.find('<')?;
            let chunk = &rest[..next];
            if !has_valid_xml_char_refs(chunk) {
                return None;
            }
            element.text.push_str(chunk);
            self.at += next;
            if !self.rest().starts_with('<') {
                return None;
            }
            if self.rest().starts_with("</") && !self.rest().starts_with(&close) {
                return None;
            }
        }
    }
}

/// Reads one document's root element, or `None` when the text is not the subset this reads or
/// contains a character forbidden by XML 1.0.
pub(crate) fn parse(text: &str) -> Option<Element> {
    if !text.chars().all(is_xml_1_0_char) {
        return None;
    }
    let mut reader = Reader { text, at: 0 };
    let root = reader.element()?;
    reader.skip_whitespace();
    reader.rest().is_empty().then_some(root)
}

/// The names in `names` that `other` also has, in order, repeated neighbours collapsed.
fn common<'a>(names: &[&'a str], other: &[&str]) -> Vec<&'a str> {
    let mut kept: Vec<&'a str> = Vec::new();
    for name in names.iter().filter(|name| other.contains(name)) {
        if kept.last() != Some(name) {
            kept.push(name);
        }
    }
    kept
}

fn names(children: &[Element]) -> Vec<&str> {
    children.iter().map(|child| child.name.as_str()).collect()
}

fn spelled(element: &Element) -> String {
    let attributes: String = element
        .attributes
        .iter()
        .map(|(key, value)| format!(" {key}=\"{value}\""))
        .collect();
    if element.self_closing {
        format!("<{}{attributes}/>", element.name)
    } else {
        format!("<{}{attributes}>", element.name)
    }
}

/// Every difference between two elements at `path`, in document order.
pub(crate) fn differences(path: &str, gateway: &Element, s3s: &Element, out: &mut Vec<XmlDifference>) {
    if gateway.name != s3s.name {
        out.push(XmlDifference::Element {
            path: path.to_owned(),
            gateway: spelled(gateway),
            s3s: spelled(s3s),
        });
        return;
    }
    if gateway.attributes != s3s.attributes || gateway.self_closing != s3s.self_closing {
        out.push(XmlDifference::Element {
            path: path.to_owned(),
            gateway: spelled(gateway),
            s3s: spelled(s3s),
        });
    }
    if gateway.text != s3s.text {
        out.push(XmlDifference::Element {
            path: path.to_owned(),
            gateway: format!("{:?}", gateway.text),
            s3s: format!("{:?}", s3s.text),
        });
    }
    if gateway.children.is_empty() && s3s.children.is_empty() {
        return;
    }
    let (left, right) = (names(&gateway.children), names(&s3s.children));
    // The order of the children both sides wrote, repeated neighbours collapsed: a child only one
    // side has is a presence difference below, and must not hide a reorder of the rest.
    if common(&left, &right) != common(&right, &left) {
        out.push(XmlDifference::Order {
            path: path.to_owned(),
            gateway: left.join(","),
            s3s: right.join(","),
        });
    }
    // Pair children by name and occurrence, so an order difference does not also read as every
    // child being different.
    let mut seen: Vec<&str> = Vec::new();
    for name in left.iter().chain(&right) {
        if seen.contains(name) {
            continue;
        }
        seen.push(name);
        let ours: Vec<&Element> = gateway.children.iter().filter(|child| child.name == *name).collect();
        let theirs: Vec<&Element> = s3s.children.iter().filter(|child| child.name == *name).collect();
        let repeated = ours.len().max(theirs.len()) > 1;
        for index in 0..ours.len().max(theirs.len()) {
            let child_path = if repeated {
                format!("{path}/{name}[{index}]")
            } else {
                format!("{path}/{name}")
            };
            match (ours.get(index), theirs.get(index)) {
                (Some(left), Some(right)) => differences(&child_path, left, right, out),
                (left, right) => out.push(XmlDifference::Element {
                    path: child_path,
                    gateway: left.map_or_else(|| "<absent>".to_owned(), |element| spelled(element)),
                    s3s: right.map_or_else(|| "<absent>".to_owned(), |element| spelled(element)),
                }),
            }
        }
    }
}

/// Every value a document holds below its root element, as `(path, value)`: each attribute at
/// `path@name` (a namespace declaration aside, which carries no member), and each element without
/// children at its path with its text, entities resolved — an empty element included, since it
/// says something by being there. Paths name elements from the root's children down, joined by
/// `/`, without the root's own name or list positions.
///
/// The seam answer diff holds one answer's values to be among the other's: every value the legacy
/// answer holds is a member it wrote, whatever the order, the namespace or the root's name.
#[cfg(test)]
pub(crate) fn values(root: &Element) -> Vec<(String, String)> {
    let mut out = Vec::new();
    attribute_values(root, "", &mut out);
    for child in &root.children {
        collect_values(child, "", &mut out);
    }
    out
}

#[cfg(test)]
fn attribute_values(element: &Element, path: &str, out: &mut Vec<(String, String)>) {
    for (key, value) in &element.attributes {
        if key != "xmlns" && !key.starts_with("xmlns:") {
            out.push((format!("{path}@{key}"), resolved(value)));
        }
    }
}

#[cfg(test)]
fn collect_values(element: &Element, prefix: &str, out: &mut Vec<(String, String)>) {
    let path = if prefix.is_empty() {
        element.name.clone()
    } else {
        format!("{prefix}/{}", element.name)
    };
    attribute_values(element, &path, out);
    if element.children.is_empty() {
        out.push((path, resolved(&element.text)));
        return;
    }
    for child in &element.children {
        collect_values(child, &path, out);
    }
}

/// `text` with the five predefined entities and numeric character references resolved; an
/// unknown or malformed reference is kept as written.
pub(crate) fn resolved(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        let Some(end) = after.find(';') else {
            out.push_str(after);
            return out;
        };
        let name = &after[1..end];
        let character = match name {
            "quot" => Some('"'),
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "apos" => Some('\''),
            _ => name
                .strip_prefix("#x")
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .or_else(|| name.strip_prefix('#').and_then(|decimal| decimal.parse().ok()))
                .and_then(char::from_u32),
        };
        match character {
            Some(character) => out.push(character),
            None => out.push_str(&after[..=end]),
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}
