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

//! Responsible for: comparing XML text escaping with the scalar loop on listing keys.
//! NOT responsible for: the layout of object listings.
//! Upstream: the text writer and its scalar reference loop.
//! Downstream: XML writer regression tests.

use super::{escape_text, escape_text_chars, plain_text_run, split_edit_cluster};

#[test]
fn a_late_edit_keeps_the_plain_prefix_in_one_run() {
    for padding in 0..16 {
        let prefix = format!("photos/\u{ff0c}/\u{1f980}/{}", "a".repeat(padding));
        for edit in ['&', '<', '>', '"', '\'', '\r', '\0', '\u{1f}'] {
            for tail in ["", "more-text-and-another&edit"] {
                let text = format!("{prefix}{edit}{tail}");
                assert_eq!(plain_text_run(&text), prefix.len(), "{text:?}");
                let mut expected = String::from("<Key>");
                escape_text_chars(&text, &mut expected);
                let mut actual = String::from("<Key>");
                escape_text(&text, &mut actual);
                assert_eq!(actual, expected, "{text:?}");
            }
        }
    }
}

#[test]
fn runs_never_copy_a_noncharacter_before_or_after_an_edit() {
    for ch in ['\u{fffe}', '\u{ffff}'] {
        for text in [
            format!("photos/long/{ch}name&tail"),
            format!("photos/long/&another/long/{ch}name"),
        ] {
            let mut expected = String::new();
            escape_text_chars(&text, &mut expected);
            let mut actual = String::new();
            escape_text(&text, &mut actual);
            assert_eq!(actual, expected, "{text:?}");
        }
    }
}

#[test]
fn closely_spaced_edits_leave_a_plain_suffix_to_copy() {
    for gap in 0..8 {
        let text = format!("{}>{}", "a".repeat(gap), "\u{7167}\u{7247}/🦀/".repeat(14));
        for end in ["", "&more", "<", "\u{fffe}"] {
            let key = format!("{text}{end}");
            let (edits, plain) = text.split_at(text.floor_char_boundary(8));
            assert_eq!(split_edit_cluster(&key, gap), Some((edits, plain, end)));
        }
    }
}

#[test]
fn a_later_edit_never_leaks_into_a_copied_suffix() {
    for offset in 0..48 {
        for edit in ['&', '<', '>', '"', '\'', '\r', '\0', '\u{fffe}', '\u{ffff}'] {
            let tail = format!("v1>/🦀{}{}{}", "a".repeat(offset), edit, "z".repeat(40));
            let text = format!("photos/<{tail}");
            let mut expected = String::from("<Key>");
            escape_text_chars(&text, &mut expected);
            let mut actual = String::from("<Key>");
            escape_text(&text, &mut actual);
            assert_eq!(actual, expected, "{text:?}");
        }
    }
}

#[test]
fn short_and_dense_tails_stay_on_the_scalar_path() {
    for tail in [format!(">{}", "x".repeat(30)), "&".repeat(128), ">1234567abcdefg&".repeat(4)] {
        assert_eq!(split_edit_cluster(&tail, 0), None, "{tail:?}");
    }
}

#[test]
fn separated_clusters_escape_every_edit_and_replace_noncharacters() {
    for gap in 0..=32 {
        for edit in ['&', '<', '>', '"', '\'', '\r', '\0', '\u{fffe}', '\u{ffff}'] {
            let key = format!(
                "photos/<v1>/season-2026/{edit}{}<v2>/{}&end",
                "x".repeat(gap),
                "\u{8cc7}\u{6599}🦀".repeat(16)
            );
            let mut expected = String::from("<Key>");
            escape_text_chars(&key, &mut expected);
            let mut actual = String::from("<Key>");
            escape_text(&key, &mut actual);
            assert_eq!(actual, expected, "{key:?}");
        }
    }
}

#[test]
fn eight_byte_tails_keep_the_first_edit_across_byte_boundaries() {
    for start in [0, 16, 32] {
        for offset in 0..=8 {
            for edit in ['&', '\r', '\0', '\u{fffe}', '\u{ffff}', '\u{ff0c}', '🦀'] {
                for end in ["", "<"] {
                    let text = format!("{}{edit}{}{end}", "p".repeat(start + offset), "a".repeat(8 - offset));
                    let first = text
                        .find(['&', '\r', '\0', '\u{fffe}', '\u{ffff}', '<'])
                        .unwrap_or(text.len());
                    assert_eq!(plain_text_run(&text), first, "{text:?}");
                }
            }
        }
    }
}
