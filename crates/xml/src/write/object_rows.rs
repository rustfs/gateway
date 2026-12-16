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

//! Size the buffer for object listings, version listings and batch delete results from the first completed row.
//!
//! The generated codecs supply the row count. Only the writer buffer grows here.
//! Row ordering, escaping and how many items may be returned stay with their callers.

use super::XmlWriter;

impl XmlWriter {
    /// Estimates the space for similar object rows from the first completed row.
    /// `start` is the writer length before that row and `count` includes it, leaving
    /// one row of slack for trailing fields. Allow modest variation in key lengths
    /// and the number of digits in sizes. A long first key or a large listing
    /// cannot request more than 256 KiB of additional space through this hint.
    pub fn reserve_object_rows(&mut self, start: usize, count: usize) {
        if count > 1 {
            let row = self.len().saturating_sub(start);
            let estimate = row.saturating_add(row / 8).min(256);
            self.out.reserve(estimate * count.min(1024));
        }
    }
}

#[test]
fn an_object_page_uses_the_first_row_to_avoid_growing_between_similar_siblings() {
    let mut writer = XmlWriter::document();
    writer.open("ListBucketResult", None);
    let row = |w: &mut XmlWriter, i: i64| {
        w.open("Contents", None);
        w.element("Key", &format!("photos/{i}.jpg"));
        w.element("LastModified", "2026-01-02T03:04:05.000Z");
        w.element_i64("Size", 8192 + i * 100);
        w.close();
    };
    let start = writer.len();
    row(&mut writer, 0);
    writer.reserve_object_rows(start, 100);
    let capacity = writer.out.capacity();
    for i in 1..100 {
        row(&mut writer, i);
    }
    writer.close();
    assert_eq!(writer.out.capacity(), capacity);
    assert_eq!(writer.finish().matches("<Contents>").count(), 100);
}

#[test]
fn an_outlier_row_cannot_reserve_its_size_for_the_entire_listing() {
    let mut writer = XmlWriter::fragment();
    writer.element("Contents", &"x".repeat(8192));
    let before = writer.out.clone();
    writer.reserve_object_rows(0, usize::MAX);
    assert!(writer.out.capacity() <= before.len() + 256 * 1024);
    assert_eq!(writer.finish(), before);
}

#[test]
fn no_row_or_no_siblings_leave_capacity_and_output_untouched() {
    let mut writer = XmlWriter::fragment();
    writer.element("Contents", "first");
    let capacity = writer.out.capacity();
    for (start, count) in [(0, 0), (0, 1), (writer.len(), 200), (usize::MAX, usize::MAX)] {
        writer.reserve_object_rows(start, count);
        assert_eq!(writer.out.capacity(), capacity);
    }
    assert_eq!(writer.finish(), "<Contents>first</Contents>");
}
