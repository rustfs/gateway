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

//! The rest of the legacy RustFS response layout the encoders render (rustfs/gateway#1078): the
//! element an answer is rooted at, the call an entity tag is written with, and a list whose
//! presence is carried.
//!
//! Responsible for: [`LEGACY_ROOTS`]; the listing-entry members written as absent when the host does
//! not hold them ([`ABSENT_WHEN_UNHELD`]); the `XmlWriter` call a scalar member is written with; and
//! the iteration and guard of a list whose presence is carried (`emit::dto::presence`): its
//! wrapper written when the list is set, and when it is not only outside the RustFS response
//! layout, as the wrapper of every list is written today.
//! NOT responsible for: the member order (`super::order`), or honouring any of it at run time
//! (`rustfs_gateway_xml::XmlWriter` under its legacy layout).
//! Upstream: the IR. Downstream: the parent's encoders and shape writers, and
//! `super::order::open_root`.

use rustfs_gateway_model::ir::{EmptyValue, OperationIr, TimestampFormat, Type};

use super::expr;

/// Keep temporary buffers alive until header suppression and insertion have finished.
pub(super) fn header_value(ty: &Type, member: &str, operation: &str) -> Result<String, String> {
    let (buffer, rendered) = match ty {
        Type::Timestamp(TimestampFormat::HttpDate) => (
            "            let mut http_date = [0; 29];\n",
            "value::render_http_date(v, &mut http_date)?".to_owned(),
        ),
        Type::ETag(context) => (
            "            let mut tag = [0; 64];\n",
            format!("&v.render_into(EtagRender::{}, &mut tag)", expr::etag_render(*context)),
        ),
        _ => ("", expr::to_wire(ty, member, operation)?),
    };
    Ok(format!("{buffer}            let rendered = {rendered};\n"))
}

/// The operations whose answer the legacy stack roots at another element than the gateway's
/// `xml.response_root`, with that element: the legacy writer roots every output at its model
/// `xmlName`, and the gateway roots the attributes answer at the element AWS documents instead
/// (`q-attributes-root-0087`).
pub const LEGACY_ROOTS: &[(&str, &str)] = &[("GetObjectAttributes", "GetObjectAttributesResponse")];

/// The element the legacy stack roots `ir`'s answer at, when it is not the gateway's.
#[must_use]
pub fn legacy_root_name(ir: &OperationIr) -> Option<&'static str> {
    LEGACY_ROOTS
        .iter()
        .find(|(operation, _)| *operation == ir.operation)
        .map(|(_, root)| *root)
        .filter(|root| ir.xml.response_root.as_deref() != Some(*root))
}

/// The required listing-entry members a host may not hold, as `(shape, member)`
/// (rustfs/gateway#1613).
///
/// Legacy-compat (rustfs/backlog#2684): legacy RustFS holds a listing entry's modification time and
/// storage class as optional and writes an entry without the one it lacks — an entry merged from
/// another system's listing, or a version record stored without either — where the model requires
/// both. Under the RustFS response layout such a member, left at its placeholder because the host
/// does not hold it, is written as no element; every other layout writes it as before, so a
/// placeholder timestamp still fails the encode. `Size` is not listed: the host always holds it.
/// The intended future behaviour is the core default, the model's required elements.
pub const ABSENT_WHEN_UNHELD: &[(&str, &str)] = &[
    ("DeleteMarkerEntry", "LastModified"),
    ("Object", "LastModified"),
    ("Object", "StorageClass"),
    ("ObjectVersion", "LastModified"),
    ("ObjectVersion", "StorageClass"),
];

/// The run-time condition, over the member bound to `v`, under which a member
/// [`ABSENT_WHEN_UNHELD`] lists is not written.
pub const UNHELD_UNDER_LEGACY_LAYOUT: &str =
    "(writer.writes_legacy_layout() && rustfs_gateway_types::WirePlaceholder::is_wire_placeholder(v))";

/// Whether `shape.member` is one [`ABSENT_WHEN_UNHELD`] lists.
#[must_use]
pub fn absent_when_unheld(shape: &str, member: &str) -> bool {
    ABSENT_WHEN_UNHELD.iter().any(|(s, m)| *s == shape && *m == member)
}

/// Wire expression for one non-URL-encoded echoed cursor, refusing XML-unrepresentable C0 controls
/// rather than letting `XmlWriter` substitute `U+FFFD`.
#[must_use]
pub fn echoed_cursor_wire(field: &rustfs_gateway_model::ir::Field, encoded: bool) -> Option<String> {
    if encoded {
        return None;
    }
    let is_cursor = matches!(field.ty, Type::OpaqueString)
        || matches!(
            field.name.as_str(),
            "ContinuationToken"
                | "NextContinuationToken"
                | "VersionIdMarker"
                | "NextVersionIdMarker"
                | "UploadIdMarker"
                | "NextUploadIdMarker"
                | "PartNumberMarker"
                | "NextPartNumberMarker"
        );
    is_cursor.then(|| format!("value::xml_cursor_text(v.as_str(), \"{}\")?", field.name))
}

/// The `XmlWriter` method one scalar body member is written with.
///
/// `empty_value_policy` chooses between writing an empty value as a paired element and dropping
/// it. Escaping is one rule, S3's, which escapes both quotes in every text node (rustfs/gateway#13)
/// — with one exception the type decides: an entity tag is written with `entity_tag_element`,
/// which under the RustFS response layout writes the tag's quotes as they are, as legacy RustFS
/// writes them, and outside it escapes them as every other text node.
#[must_use]
pub fn element_call(ty: &Type, policy: EmptyValue) -> &'static str {
    match (ty, policy) {
        (Type::ETag(_), EmptyValue::Emit) => "entity_tag_element",
        (Type::ETag(_), EmptyValue::Omit) => "entity_tag_element_if_present",
        (_, EmptyValue::Emit) => "element",
        (_, EmptyValue::Omit) => "element_if_present",
    }
}

/// Decimal and ISO timestamp text is never empty. A filter on the rendered value
/// still needs the string before the writer receives it.
#[must_use]
pub fn scalar_element(ty: &Type, policy: EmptyValue, rendered: String, value_filter: Option<&str>) -> (&'static str, String) {
    match (ty, value_filter) {
        (Type::Integer, None) => ("element_i64", "i64::from(*v)".to_owned()),
        (Type::Long, None) => ("element_i64", "*v".to_owned()),
        (Type::Timestamp(TimestampFormat::Iso8601), None) => ("element", "value::render_iso8601(v, &mut [0; 24])?".to_owned()),
        (Type::ETag(context), None) => (
            element_call(ty, policy),
            format!("&v.render_into(EtagRender::{}, &mut [0; 64])", expr::etag_render(*context)),
        ),
        _ => (element_call(ty, policy), rendered),
    }
}

/// The loop header over a list member's entries at `pad`, each bound to `item`: over the list
/// itself, or over the list a member whose presence is carried holds when it is set.
#[must_use]
pub fn for_items(pad: &str, item: &str, source: &str, presence: bool) -> String {
    if presence {
        format!("{pad}for {item} in {source}.iter().flatten() {{\n")
    } else {
        format!("{pad}for {item} in &{source} {{\n")
    }
}

/// Guards the lines `out` holds for one list member whose presence is carried: they are written
/// when the list is set, and when it is not only outside the RustFS response layout — the legacy
/// stack writes no element for an unset list, and every other deployment writes the empty wrapper
/// it always has. Nothing changes for any other list.
pub fn guard(out: &mut String, pad: &str, source: &str, presence: bool) {
    if !presence {
        return;
    }
    let mut guarded = format!("{pad}if {source}.is_some() || !writer.writes_legacy_layout() {{\n");
    for line in out.lines() {
        if line.is_empty() {
            guarded.push('\n');
        } else {
            guarded.push_str("    ");
            guarded.push_str(line);
            guarded.push('\n');
        }
    }
    guarded.push_str(pad);
    guarded.push_str("}\n");
    *out = guarded;
}

#[test]
fn filtered_integers_still_expose_the_rendered_text_to_omit_when() {
    for ty in [Type::Long, Type::Integer] {
        let (call, value) = scalar_element(&ty, EmptyValue::Omit, "&v.to_string()".to_owned(), Some("rendered != \"0\""));
        assert_eq!(call, "element_if_present");
        assert_eq!(value, "&v.to_string()");
    }
}

#[test]
fn n_only_unfiltered_extended_iso8601_uses_the_fixed_xml_buffer() {
    for (format, filter) in [
        (TimestampFormat::Iso8601, Some("!rendered.is_empty()")),
        (TimestampFormat::HttpDate, None),
        (TimestampFormat::Iso8601Basic, None),
        (TimestampFormat::EpochSeconds, None),
    ] {
        let (call, value) = scalar_element(&Type::Timestamp(format), EmptyValue::Omit, "text".to_owned(), filter);
        assert_eq!(call, "element_if_present");
        assert_eq!(value, "text");
    }
    let (_, value) = scalar_element(&Type::Timestamp(TimestampFormat::Iso8601), EmptyValue::Emit, "text".to_owned(), None);
    assert_eq!(value, "value::render_iso8601(v, &mut [0; 24])?");
}
