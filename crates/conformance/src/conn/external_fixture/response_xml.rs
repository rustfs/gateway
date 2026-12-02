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

//! The one reader of fixture-control response documents.
//!
//! Responsible for: strictly reading a small S3 response document and returning, for every element
//! at a named path, its direct children's names and text. It refuses rather than guesses: a body
//! that is not well-formed, has another root, a DOCTYPE, an undeclared entity, a malformed
//! attribute or comment, or text beside elements is `None`.
//! NOT responsible for: what a caller requires of those children (`multipart`, `versioned`,
//! `writes`), or judging a case's response body (`crate::xml`).
//! Upstream: fixture controls; downstream: `quick_xml`.

/// The direct children of one element: local name and text, `None` for a child with element content.
pub(super) type Children = Vec<(Vec<u8>, Option<String>)>;

struct Open {
    child_name: Option<Vec<u8>>,
    text: String,
    has_elements: bool,
    matches_path: bool,
}

/// The children of every element whose local-name path from the root is `path`, in document order.
pub(super) fn element_texts(body: &[u8], path: &[&[u8]]) -> Option<Vec<Children>> {
    use quick_xml::{Reader, escape::resolve_predefined_entity, events::Event};
    let mut reader = Reader::from_reader(body);
    reader.config_mut().expand_empty_elements = true;
    reader.config_mut().check_comments = true;
    let mut stack: Vec<Open> = Vec::new();
    let mut items: Vec<Children> = Vec::new();
    let mut root_seen = false;
    loop {
        match reader.read_event().ok()? {
            Event::Start(element) => {
                for attribute in element.attributes() {
                    attribute.ok()?;
                }
                let depth = stack.len();
                let name = element.local_name();
                let name = name.as_ref().as_bytes();
                let parent_matches = match stack.last_mut() {
                    None if root_seen || path.first() != Some(&name) => return None,
                    None => {
                        root_seen = true;
                        true
                    }
                    Some(parent) => {
                        parent.has_elements = true;
                        parent.matches_path
                    }
                };
                let matches_path = parent_matches && path.get(depth) == Some(&name);
                if matches_path && depth + 1 == path.len() {
                    items.push(Vec::new());
                }
                stack.push(Open {
                    child_name: (parent_matches && depth == path.len()).then(|| name.to_vec()),
                    text: String::new(),
                    has_elements: false,
                    matches_path,
                });
            }
            Event::End(_) => {
                let open = stack.pop()?;
                if open.has_elements && !open.text.trim().is_empty() {
                    return None;
                }
                if let Some(name) = open.child_name {
                    let text = (!open.has_elements).then_some(open.text);
                    items.last_mut()?.push((name, text));
                }
            }
            Event::Text(text) => {
                let text = text.xml10_content();
                match stack.last_mut() {
                    Some(open) => open.text.push_str(&text),
                    None if text.trim().is_empty() => {}
                    None => return None,
                }
            }
            Event::CData(text) => stack.last_mut()?.text.push_str(&text.xml10_content()),
            Event::GeneralRef(reference) => {
                let open = stack.last_mut()?;
                match reference.resolve_char_ref().ok()? {
                    Some(character) => open.text.push(character),
                    None => open.text.push_str(resolve_predefined_entity(reference.as_ref())?),
                }
            }
            Event::Decl(_) if root_seen => return None,
            Event::DocType(_) => return None,
            Event::Eof => return (root_seen && stack.is_empty()).then_some(items),
            _ => {}
        }
    }
}

/// The texts of every child named `name` across `children`.
pub(super) fn texts<'a>(children: &'a Children, name: &'a [u8]) -> impl Iterator<Item = Option<&'a str>> + 'a {
    children
        .iter()
        .filter(move |(child, _)| child == name)
        .map(|(_, text)| text.as_deref())
}

#[cfg(test)]
mod tests {
    use super::element_texts;

    #[test]
    fn collects_only_matching_children_in_document_order() {
        let body = concat!(
            "<Root><Other><Item><Key>decoy</Key></Item></Other>",
            "<Group><Item><Key>first</Key></Item>",
            "<Item><Key>second</Key><Nested><Leaf>value</Leaf></Nested></Item></Group></Root>"
        );
        assert_eq!(
            element_texts(body.as_bytes(), &[b"Root", b"Group", b"Item"]),
            Some(vec![
                vec![(b"Key".to_vec(), Some("first".to_owned()))],
                vec![(b"Key".to_vec(), Some("second".to_owned())), (b"Nested".to_vec(), None)],
            ])
        );
    }

    #[test]
    fn n_rejects_mixed_content_outside_the_requested_path() {
        let body = b"<Root><Other>mixed<Item/></Other><Group><Item/></Group></Root>";
        assert!(element_texts(body, &[b"Root", b"Group", b"Item"]).is_none());
    }

    #[test]
    fn n_rejects_invalid_utf8_in_an_ignored_comment() {
        let body = b"<Root><Other><!--\xff--></Other><Group><Item/></Group></Root>";
        assert!(element_texts(body, &[b"Root", b"Group", b"Item"]).is_none());
    }
}
