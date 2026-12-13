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

//! One-shot lifecycle transition execution for current object versions.
//!
//! Responsible for: preflighting transition policies, choosing due current-object actions, and
//! atomically changing the persisted storage-class projection. NOT responsible for: scheduling,
//! moving bytes between physical tiers, expiration, or noncurrent-version actions. Upstream:
//! lifecycle selection and version authority. Downstream: filesystem GET, HEAD, and list handlers.

use rustfs_gateway::dto::{LifecycleRule, Status, StorageClass, Transition};
use rustfs_gateway::{ErrorCode, HandlerError};

use super::lifecycle::{LifecycleRecord, days_deadline, rule_selects};
use super::versioning::CurrentObjectRecord;
use super::{FsBackend, storage_error};

const DEFAULT_MINIMUM_BYTES: i64 = 128 * 1024;

struct SelectedTransition {
    bucket: String,
    key: String,
    sequence: u64,
    storage_class: StorageClass,
}

impl FsBackend {
    /// Runs one lifecycle-transition sweep and returns the number of current objects changed.
    ///
    /// Every lifecycle and version record is validated before the first write. The write uses the
    /// observed current-version sequence as a compare-and-set token, so a stale sweep never
    /// rewrites a newer object.
    ///
    /// # Errors
    ///
    /// Returns a handler error without changing any storage class when preflight encounters an
    /// unsafe or corrupt authority, or a due action names an unsupported transition class.
    pub async fn transition_lifecycle_once(&self) -> Result<usize, HandlerError> {
        let now = self.clock.now().unix_seconds();
        let mut selected = Vec::new();
        for bucket in self.lifecycle_buckets().await? {
            let Some(lifecycle) = self.optional_lifecycle(&bucket).await? else {
                continue;
            };
            for object in self.current_object_records(&bucket).await? {
                if let Some(storage_class) = selected_class(&lifecycle, &object, now, self.lifecycle_day_seconds)? {
                    selected.push(SelectedTransition {
                        bucket: bucket.clone(),
                        key: object.key,
                        sequence: object.sequence,
                        storage_class,
                    });
                }
            }
        }

        let mut changed = 0;
        for transition in selected {
            if self
                .transition_current_if_unchanged(
                    &transition.bucket,
                    &transition.key,
                    transition.sequence,
                    &transition.storage_class,
                )
                .await?
            {
                changed += 1;
            }
        }
        Ok(changed)
    }
}

fn selected_class(
    lifecycle: &LifecycleRecord,
    object: &CurrentObjectRecord,
    now: i64,
    day_seconds: i64,
) -> Result<Option<StorageClass>, HandlerError> {
    let mut by_deadline = std::collections::BTreeMap::<i64, StorageClass>::new();
    for rule in &lifecycle.configuration.rules {
        if rule.status.as_str() != Status::ENABLED.as_str() || !rule_selects(rule, object) {
            continue;
        }
        for action in &rule.transitions {
            let Some(due) = transition_deadline(action, object.modified, day_seconds).filter(|due| *due <= now) else {
                continue;
            };
            let class = action
                .storage_class
                .as_ref()
                .and_then(|value| transition_storage_class(value.as_str()))
                .ok_or_else(storage_error)?;
            // Keep the current class in the tie. Otherwise the next sweep can apply
            // yesterday's losing rule as soon as the winner is no longer a move.
            if (class.as_str() == object.storage_class.as_str() || allows_transition(&object.storage_class, &class))
                && transition_size_allows(lifecycle, rule, object.size, &class)
                && by_deadline
                    .get(&due)
                    .is_none_or(|prior| conflict_priority(&class) > conflict_priority(prior))
            {
                by_deadline.insert(due, class);
            }
        }
    }
    Ok(by_deadline
        .into_values()
        .filter(|class| allows_transition(&object.storage_class, class))
        .max_by_key(transition_priority))
}

/// For actions due together, Intelligent-Tiering wins except against Glacier Flexible
/// Retrieval and Deep Archive. A later rule can still move the object to a colder tier.
/// https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-conflicts.html
fn conflict_priority(class: &StorageClass) -> (bool, u8) {
    let preferred = matches!(class.as_str(), "INTELLIGENT_TIERING" | "GLACIER" | "DEEP_ARCHIVE");
    (preferred, transition_priority(class))
}

/// Progress through storage classes across distinct deadlines.
fn transition_priority(class: &StorageClass) -> u8 {
    match class.as_str() {
        "DEEP_ARCHIVE" => 6,
        "GLACIER" => 5,
        "GLACIER_IR" => 4,
        "ONEZONE_IA" => 3,
        "INTELLIGENT_TIERING" => 2,
        "STANDARD_IA" => 1,
        _ => 0,
    }
}

/// Check the destination against the current storage class again under the version lock:
/// another sweep can change the class without changing the sequence. The reference
/// backend tracks Intelligent-Tiering as one class, without individual access tiers.
/// https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-transition-general-considerations.html
pub(super) fn allows_transition(from: &StorageClass, to: &StorageClass) -> bool {
    match from.as_str() {
        "DEEP_ARCHIVE" => false,
        "GLACIER" => to.as_str() == "DEEP_ARCHIVE",
        "ONEZONE_IA" | "GLACIER_IR" => matches!(to.as_str(), "GLACIER" | "DEEP_ARCHIVE"),
        "INTELLIGENT_TIERING" => matches!(to.as_str(), "ONEZONE_IA" | "GLACIER_IR" | "GLACIER" | "DEEP_ARCHIVE"),
        "STANDARD_IA" => matches!(
            to.as_str(),
            "INTELLIGENT_TIERING" | "ONEZONE_IA" | "GLACIER_IR" | "GLACIER" | "DEEP_ARCHIVE"
        ),
        "STANDARD" | "REDUCED_REDUNDANCY" => matches!(
            to.as_str(),
            "STANDARD_IA" | "INTELLIGENT_TIERING" | "ONEZONE_IA" | "GLACIER_IR" | "GLACIER" | "DEEP_ARCHIVE"
        ),
        _ => false,
    }
}

fn transition_deadline(action: &Transition, modified: i64, day_seconds: i64) -> Option<i64> {
    let days = match action.days {
        Some(0) => Some(modified),
        Some(days) => days_deadline(modified, days, day_seconds),
        None => None,
    };
    action.date.as_ref().map(|date| date.secs()).into_iter().chain(days).min()
}

fn transition_size_allows(lifecycle: &LifecycleRecord, rule: &LifecycleRule, size: i64, class: &StorageClass) -> bool {
    if has_explicit_size_filter(rule) {
        return true;
    }
    match lifecycle.minimum_object_size.as_ref().map(|value| value.as_str()) {
        Some("varies_by_storage_class") => size >= DEFAULT_MINIMUM_BYTES || matches!(class.as_str(), "GLACIER" | "DEEP_ARCHIVE"),
        _ => size >= DEFAULT_MINIMUM_BYTES,
    }
}

fn has_explicit_size_filter(rule: &LifecycleRule) -> bool {
    rule.filter.as_ref().is_some_and(|filter| {
        filter.object_size_greater_than.is_some()
            || filter.object_size_less_than.is_some()
            || filter
                .and
                .as_ref()
                .is_some_and(|and| and.object_size_greater_than.is_some() || and.object_size_less_than.is_some())
    })
}

pub(super) fn persisted_storage_class(value: String) -> Option<StorageClass> {
    matches!(
        value.as_str(),
        "STANDARD"
            | "REDUCED_REDUNDANCY"
            | "STANDARD_IA"
            | "ONEZONE_IA"
            | "INTELLIGENT_TIERING"
            | "GLACIER"
            | "DEEP_ARCHIVE"
            | "GLACIER_IR"
    )
    .then(|| StorageClass::custom(value.to_owned()))
}

/// The storage class a `PutObject`, `CopyObject` or `CreateMultipartUpload` names, as this backend will record it.
///
/// Only the classes a record may carry are accepted, so a class this backend could store but never
/// read back is refused before any byte is written rather than corrupting the version it names.
///
/// # Errors
///
/// [`ErrorCode::INVALID_STORAGE_CLASS`] for any other class.
pub(super) fn requested_storage_class(requested: Option<&StorageClass>) -> Result<Option<StorageClass>, HandlerError> {
    requested
        .map(|class| persisted_storage_class(class.as_str().to_owned()).ok_or_else(invalid_storage_class))
        .transpose()
}

/// The refusal of a storage class a write may not name.
pub(super) fn invalid_storage_class() -> HandlerError {
    HandlerError::new(ErrorCode::INVALID_STORAGE_CLASS, "The storage class you specified is not valid")
}

fn transition_storage_class(value: &str) -> Option<StorageClass> {
    matches!(
        value,
        "STANDARD_IA" | "ONEZONE_IA" | "INTELLIGENT_TIERING" | "GLACIER" | "DEEP_ARCHIVE" | "GLACIER_IR"
    )
    .then(|| StorageClass::custom(value.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colder_tiers_cannot_return_to_ia_or_switch_between_sibling_tiers() {
        let allowed = |from: &str, to: &str| {
            allows_transition(&StorageClass::custom(from.to_owned()), &StorageClass::custom(to.to_owned()))
        };
        for class in ["ONEZONE_IA", "GLACIER_IR", "INTELLIGENT_TIERING"] {
            assert!(!allowed(class, "STANDARD_IA"), "{class}");
            assert!(allowed(class, "GLACIER"), "{class}");
        }
        assert!(!allowed("ONEZONE_IA", "GLACIER_IR"));
        assert!(!allowed("GLACIER_IR", "ONEZONE_IA"));
        assert!(!allowed("GLACIER_IR", "INTELLIGENT_TIERING"));
        assert!(allowed("STANDARD_IA", "INTELLIGENT_TIERING"));
    }

    #[test]
    fn allows_transition_strictly_increases_priority_and_blocks_returns() {
        let targets = [
            "STANDARD_IA",
            "INTELLIGENT_TIERING",
            "ONEZONE_IA",
            "GLACIER_IR",
            "GLACIER",
            "DEEP_ARCHIVE",
        ];
        let priorities: std::collections::BTreeSet<u8> = targets
            .iter()
            .map(|name| transition_priority(&StorageClass::custom((*name).to_owned())))
            .collect();
        assert_eq!(priorities.len(), targets.len());
        assert!(!priorities.contains(&0));

        let all_classes = [
            "STANDARD",
            "REDUCED_REDUNDANCY",
            "STANDARD_IA",
            "INTELLIGENT_TIERING",
            "ONEZONE_IA",
            "GLACIER_IR",
            "GLACIER",
            "DEEP_ARCHIVE",
            "UNKNOWN",
        ];
        for from in all_classes {
            let from_class = StorageClass::custom(from.to_owned());
            for to in all_classes {
                let to_class = StorageClass::custom(to.to_owned());
                if allows_transition(&from_class, &to_class) {
                    assert!(
                        transition_priority(&to_class) > transition_priority(&from_class),
                        "{from} -> {to} must strictly increase priority"
                    );
                    assert!(transition_storage_class(to).is_some(), "{from} -> {to} must be a target class");
                }
            }
            for non_target in ["STANDARD", "REDUCED_REDUNDANCY", "UNKNOWN"] {
                let non_target_class = StorageClass::custom(non_target.to_owned());
                assert!(!allows_transition(&from_class, &non_target_class), "{from} -> {non_target}");
            }
            assert!(!allows_transition(&from_class, &from_class), "{from} -> {from}");
        }
    }

    #[test]
    fn transition_deadlines_preserve_immediate_and_debug_days() {
        let due = |days, modified, now, day_seconds| {
            let action = Transition {
                date: None,
                days: Some(days),
                storage_class: None,
            };
            transition_deadline(&action, modified, day_seconds).is_some_and(|deadline| now >= deadline)
        };
        assert!(!due(-1, 123, 123, 86_400));
        assert!(due(0, 123, 123, 86_400));
        assert!(!due(1, 123, 129, 7));
        assert!(due(1, 123, 130, 7));
        assert!(due(1, 86_400, 172_800, 86_400));
        assert!(!due(1, i64::MAX - 86_400, i64::MAX, 86_400));
    }
}
