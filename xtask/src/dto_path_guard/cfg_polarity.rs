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

//! Test-polarity evaluation for cfg predicates in the DTO path guard.
//!
//! Responsible for: deciding whether a parsed cfg predicate should be widened in a given test or
//! normal probe, including dead-branch widening when the predicate is false independent of test
//! polarity. NOT responsible for: token scanning, overlay rewriting, or rustc invocation. Upstream:
//! parsed cfg expressions from `cfg_scan`. Downstream: `cfg_scan` overlay decisions.

use super::cfg_scan::CfgExpr;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CfgTruth {
    False,
    Unknown,
    True,
}

fn evaluate_cfg(expression: &CfgExpr, test_cfg: bool) -> CfgTruth {
    match expression {
        CfgExpr::Test => {
            if test_cfg {
                CfgTruth::True
            } else {
                CfgTruth::False
            }
        }
        CfgExpr::Other | CfgExpr::Feature(_) => CfgTruth::Unknown,
        CfgExpr::Not(child) => match evaluate_cfg(child, test_cfg) {
            CfgTruth::False => CfgTruth::True,
            CfgTruth::True => CfgTruth::False,
            CfgTruth::Unknown => CfgTruth::Unknown,
        },
        CfgExpr::Any(children) => {
            let mut result = CfgTruth::False;
            for child in children {
                result = match (result, evaluate_cfg(child, test_cfg)) {
                    (CfgTruth::True, _) | (_, CfgTruth::True) => CfgTruth::True,
                    (CfgTruth::Unknown, _) | (_, CfgTruth::Unknown) => CfgTruth::Unknown,
                    _ => CfgTruth::False,
                };
            }
            result
        }
        CfgExpr::All(children) => {
            let mut result = CfgTruth::True;
            for child in children {
                result = match (result, evaluate_cfg(child, test_cfg)) {
                    (CfgTruth::False, _) | (_, CfgTruth::False) => CfgTruth::False,
                    (CfgTruth::Unknown, _) | (_, CfgTruth::Unknown) => CfgTruth::Unknown,
                    _ => CfgTruth::True,
                };
            }
            result
        }
    }
}

fn expression_test_polarity(expression: &CfgExpr) -> (bool, bool) {
    fn walk(expression: &CfgExpr, negated: bool) -> (bool, bool) {
        match expression {
            CfgExpr::Test => {
                if negated {
                    (false, true)
                } else {
                    (true, false)
                }
            }
            CfgExpr::Other | CfgExpr::Feature(_) => (false, false),
            CfgExpr::Not(child) => walk(child, !negated),
            CfgExpr::Any(children) | CfgExpr::All(children) => {
                let mut positive = false;
                let mut negative = false;
                for child in children {
                    let (child_positive, child_negative) = walk(child, negated);
                    positive |= child_positive;
                    negative |= child_negative;
                }
                (positive, negative)
            }
        }
    }
    walk(expression, false)
}

pub(super) fn expression_active_at(expression: &CfgExpr, test_cfg: bool) -> bool {
    if evaluate_cfg(expression, test_cfg) != CfgTruth::False {
        return true;
    }
    // Stated-false branches are still widened (for example `cfg(any())`), except when the solver
    // can only be false because of the current `test` polarity (such as `all(test, any())` in a
    // normal build). The old polarity filter keeps dead branches compatible with their side.
    let (positive_test, negative_test) = expression_test_polarity(expression);
    if test_cfg {
        positive_test || !negative_test
    } else {
        negative_test || !positive_test
    }
}
