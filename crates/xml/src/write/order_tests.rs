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

//! Checks child ordering in the legacy writer, including the scratch space used for long runs.
//! These tests drive the writer directly, without relying on operation-specific XML codecs.

use super::{COMPACT_DECLARATION, XmlWriter};

#[test]
fn adjacent_children_share_an_ordering_entry_only_within_the_same_parent() {
    let mut writer = XmlWriter::document();
    writer.legacy_layout(true);
    writer.open("Page", None);
    writer.order_children(&["First", "Row"]);
    for _ in 0..1000 {
        writer.open("Row", None);
        writer.order_children(&["A", "B"]);
        // B has the same rank as the enclosing Row. It still starts a new run.
        writer.element("B", "1");
        writer.element("B", "2");
        writer.element("A", "\u{03b1}");
        writer.close();
    }
    let ordering = writer.ordering.as_deref().expect("legacy ordering");
    assert_eq!(ordering.children.len(), 1);
    assert!(ordering.children.capacity() < 16, "only three runs overlap");
    writer.element("First", "head");
    writer.element("Other", "x");
    writer.element("Unknown", "y");
    writer.element("Row", "last");
    writer.close();
    assert_eq!(
        writer.finish(),
        format!(
            "{COMPACT_DECLARATION}<Page><First>head</First>{}<Row>last</Row><Other>x</Other><Unknown>y</Unknown></Page>",
            "<Row><A>\u{03b1}</A><B>1</B><B>2</B></Row>".repeat(1000)
        )
    );
}

#[test]
fn large_run_moves_without_a_second_page_buffer() {
    let value = "\u{03bb}".repeat(16_384);
    for [a, row, b] in [[value.as_str(), "m", "end"], ["x", &value, "second"], ["first", "m", &value]] {
        let fields = [("A", a), ("Row", row), ("B", b)];
        let expected = format!("{COMPACT_DECLARATION}<Page><A>{a}</A><Row>{row}</Row><B>{b}</B></Page>");
        for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
            let mut writer = XmlWriter::document();
            writer.legacy_layout(true);
            writer.open("Page", None);
            writer.order_children(&["A", "Row", "B"]);
            for index in order {
                let (name, text) = fields[index];
                writer.element(name, text);
            }
            writer.close();
            let scratch = writer.ordering.as_deref().expect("legacy ordering").arranged.capacity();
            assert_eq!(writer.finish(), expected, "order {order:?}");
            assert!(scratch < value.len(), "{order:?} used {scratch} scratch bytes");
        }
    }
}
