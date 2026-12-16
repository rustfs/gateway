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

//! Field-level boolean spelling selected by typed codec quirks.
//!
//! Responsible for: resolving one boolean field's accepted wire spelling from a typed rule.
//! NOT responsible for: parsing the value or selecting a field by free-text metadata. Upstream:
//! operation and field quirk references. Downstream: the scalar expression emitter.

use rustfs_gateway_model::ir::{Field, OperationIr, Type};
use rustfs_gateway_model::{BooleanSpellingValue, CodecRule, CodecValue};

use super::CodecRules;

/// The boolean spelling selected for one field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BooleanSpelling {
    /// ASCII-case-insensitive `true` and `false`.
    AsciiCaseInsensitive,
    /// Lower-case `true` and `false` only.
    LowercaseOnly,
    /// True only for exact lower-case `true`; every other value is false.
    TrueElseFalse,
}

/// Resolves the typed spelling rule for one field.
///
/// An operation-level boolean rule is accepted only when the operation has exactly one boolean
/// input across its top-level fields and nested shapes. That makes the attachment mechanical and
/// fails code generation if a later model revision makes the target ambiguous.
pub fn of(ir: &OperationIr, field: &Field, rules: &CodecRules) -> Result<Option<BooleanSpelling>, String> {
    if !matches!(field.ty, Type::Boolean) {
        return Ok(None);
    }
    let mut found = None;
    for id in &field.quirk_refs {
        if let Some(policy) = rule_spelling(rules.get(id)) {
            record(&mut found, policy, ir, field)?;
        }
    }
    let operation: Vec<BooleanSpelling> = ir.quirk_refs.iter().filter_map(|id| rule_spelling(rules.get(id))).collect();
    if !operation.is_empty() && boolean_field_count(ir) != 1 {
        return Err(format!(
            "codec {}: an operation-level boolean spelling rule requires exactly one boolean field",
            ir.operation
        ));
    }
    for policy in operation {
        record(&mut found, policy, ir, field)?;
    }
    Ok(found)
}

fn rule_spelling(rule: Option<&CodecRule>) -> Option<BooleanSpelling> {
    match rule?.current {
        CodecValue::BooleanSpelling(BooleanSpellingValue::AsciiCaseInsensitive) => Some(BooleanSpelling::AsciiCaseInsensitive),
        CodecValue::BooleanSpelling(BooleanSpellingValue::LowercaseOnly) => Some(BooleanSpelling::LowercaseOnly),
        CodecValue::BooleanSpelling(BooleanSpellingValue::TrueElseFalse) => Some(BooleanSpelling::TrueElseFalse),
        _ => None,
    }
}

fn record(found: &mut Option<BooleanSpelling>, policy: BooleanSpelling, ir: &OperationIr, field: &Field) -> Result<(), String> {
    if found.is_some_and(|current| current != policy) {
        return Err(format!("codec {}.{}: boolean spelling rules disagree", ir.operation, field.name));
    }
    *found = Some(policy);
    Ok(())
}

fn boolean_field_count(ir: &OperationIr) -> usize {
    ir.input
        .iter()
        .chain(ir.shapes.values().flat_map(|shape| &shape.fields))
        .filter(|field| matches!(field.ty, Type::Boolean))
        .count()
}
