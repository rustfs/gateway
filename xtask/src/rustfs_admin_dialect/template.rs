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

//! A route's path template as the generator reads it: its segments, its parameters and the one
//! that is its bucket, the literal-over-parameter shadowing between routes, and the operation
//! name a route gets.
//!
//! Responsible for: [`template_params`] under ADR-0027's rule and ADR-0030's bucket binding,
//! [`shadowing`] under ADR-0027 (b) and ADR-0031 (d), and [`type_name`] with its file stem [`snake`].
//! NOT responsible for: choosing or ruling the routes, or rendering anything (`super`).
//! Upstream: `super::Route` and `super::Declared`. Downstream: `super::plan`.

use super::{Declared, Route, Surface};

/// The template parameters ADR-0025 (c) binds as the authorisation bucket (ADR-0030); every other
/// parameter is service-level (ADR-0027).
const BUCKET_PARAMS: &[&str] = &["bucket", "warehouse"];

/// A later operation whose parameter meets this operation's literal segment.
pub(super) struct Shadow {
    pub(super) shadowed: String,
    pub(super) literal: String,
    pub(super) param: String,
}

/// One segment of an inventory path: literal text, a whole-segment `{parameter}`, or a
/// `{parameter}` followed by literal text in the same segment (`{id}.zip`), which the dialect
/// matches as one opaque capture of the whole segment (ADR-0040; rustfs/backlog#2753).
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Segment<'a> {
    Literal(&'a str),
    Param(&'a str),
    Affixed(&'a str, &'a str),
}

pub(super) fn segments(path: &str) -> impl Iterator<Item = Segment<'_>> {
    path.split('/').map(|segment| match segment.strip_prefix('{') {
        Some(inner) => match inner.split_once('}') {
            Some((name, "")) => Segment::Param(name),
            Some((name, suffix)) if !suffix.contains(['{', '}']) => Segment::Affixed(name, suffix),
            _ => Segment::Literal(segment),
        },
        None => Segment::Literal(segment),
    })
}

/// A route's template: its parameters in path order, and the one ADR-0025 (c) binds as the
/// authorisation bucket, if any (ADR-0030).
pub(super) struct Template {
    /// Every parameter, in path order, the bucket included: each is decoded into
    /// `RequestContextView::path_params()`.
    pub(super) params: Vec<String>,
    /// The `{bucket}` or `{warehouse}` parameter, which is the operation's bucket.
    pub(super) bucket: Option<String>,
}

/// A route's template under ADR-0027's rule: each parameter is a whole segment named by a
/// lowercase identifier, the inventory lists exactly these, none repeats, and at most one is a
/// bucket, which ADR-0030 binds. An empty segment is allowed only as a trailing `/`, which RustFS
/// registers `POST heal/` with and core matches exactly (ADR-0030).
pub(super) fn template_params(route: &Route, at: &str) -> Result<Template, String> {
    let mut params: Vec<String> = Vec::new();
    let mut bucket = None;
    let mut all: Vec<Segment<'_>> = segments(route.path.strip_prefix('/').unwrap_or(&route.path)).collect();
    if matches!(all.last(), Some(Segment::Literal(""))) && all.len() > 1 {
        if matches!(all.get(all.len() - 2), Some(Segment::Param(name)) if name.starts_with('*')) {
            return Err(format!("{at}: a catch-all must be last"));
        }
        all.pop();
    }
    let raw_params: Vec<String> = all
        .iter()
        .filter_map(|segment| match segment {
            Segment::Param(name) | Segment::Affixed(name, _) => Some((*name).to_owned()),
            Segment::Literal(_) => None,
        })
        .collect();
    let count = all.len();
    for (index, segment) in all.into_iter().enumerate() {
        match segment {
            Segment::Literal("") => return Err(format!("{at}: an empty segment that is not a trailing '/'")),
            Segment::Literal(text) if text.contains(['{', '}']) => {
                return Err(format!("{at}: a parameter shares its segment with literal text"));
            }
            Segment::Literal(_) => {}
            Segment::Param(name) | Segment::Affixed(name, _) => {
                let affixed = matches!(segment, Segment::Affixed(..));
                let catch_all = name.starts_with('*');
                let name = name.strip_prefix('*').unwrap_or(name);
                if catch_all && index + 1 != count {
                    return Err(format!("{at}: a catch-all must be last"));
                }
                if affixed && (catch_all || !name.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_')) {
                    return Err(format!("{at}: an affixed parameter is one lowercase identifier, never a catch-all"));
                }
                if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_') {
                    return Err(format!("{at}: the parameter {{{name}}} is not a lowercase identifier"));
                }
                if params.iter().any(|seen| seen == name) {
                    return Err(format!("{at}: the parameter {{{name}}} appears twice"));
                }
                if BUCKET_PARAMS.contains(&name) {
                    if catch_all {
                        return Err(format!("{at}: a catch-all cannot bind a bucket"));
                    }
                    // Core strips these literal v5 actions before binding the bucket. Other
                    // affixed parameters are opaque and cannot identify the resource.
                    let bucket_action = route.method == "POST"
                        && matches!(
                            route.path.as_str(),
                            "/rustfs/admin/v5/buckets/{bucket}:recover"
                                | "/rustfs/admin/v5/buckets/{bucket}:repairReplicaMetadata"
                                | "/rustfs/admin/v5/buckets/{bucket}:repairReplicaTags"
                        );
                    if affixed && !bucket_action {
                        return Err(format!("{at}: an affixed parameter cannot bind a bucket"));
                    }
                    if bucket.is_some() {
                        return Err(format!("{at}: two parameters name a bucket"));
                    }
                    bucket = Some(name.to_owned());
                }
                params.push(name.to_owned());
            }
        }
    }
    if raw_params != route.path_params {
        return Err(format!("{at}: the template names {raw_params:?}, the inventory {:?}", route.path_params));
    }
    Ok(Template { params, bucket })
}

/// Unlike an opaque legacy affix, a terminal v5 action is a required literal part of the path.
fn terminal_action(path: &str) -> Option<&str> {
    let segment = path.strip_prefix("/rustfs/admin/v5/")?.rsplit('/').next()?;
    let (_, action) = segment.strip_prefix('{')?.split_once("}:")?;
    (!action.is_empty() && action.bytes().all(|byte| byte.is_ascii_alphanumeric())).then_some(action)
}

/// Every pair of declared operations whose rows overlap, as `(winner, shadowed)` indices, under
/// ADR-0027's rule as ADR-0031 (d) completes it: at the first position where one route has a
/// literal segment and the other a parameter, the literal wins, as in RustFS's `matchit` router;
/// the winner must come first in inventory order, so it has the lower precedence. An overlap no
/// literal orders, or one whose literal route comes later, is refused. A trailing `/` meets no
/// parameter (ADR-0030).
pub(super) fn shadowing(declared: &[Declared]) -> Result<Vec<(usize, usize, Shadow)>, String> {
    let mut pairs = Vec::new();
    for (a, first) in declared.iter().enumerate() {
        let action = terminal_action(&first.path);
        for (b, second) in declared.iter().enumerate().skip(a + 1) {
            let queries_differ = matches!((first.query, second.query), (Some(x), Some(y)) if x != y);
            if first.method != second.method || queries_differ {
                continue;
            }
            if action.is_some_and(|name| terminal_action(&second.path).is_some_and(|other| name != other)) {
                continue;
            }
            let (x, y): (Vec<Segment<'_>>, Vec<Segment<'_>>) =
                (segments(&first.path).collect(), segments(&second.path).collect());
            let (x, y): (Vec<Segment<'_>>, Vec<Segment<'_>>) =
                (x.into_iter().map(as_param).collect(), y.into_iter().map(as_param).collect());
            if x.iter()
                .chain(&y)
                .any(|segment| matches!(segment, Segment::Param(name) if name.starts_with('*')))
            {
                if catch_all_overlap(&x, &y) {
                    return Err(format!(
                        "{} and {} have a catch-all overlap that needs an explicit generator rule",
                        first.name, second.name
                    ));
                }
                continue;
            }
            if x.len() != y.len() {
                continue;
            }
            // `Some(true)` when the first route's literal decides, `Some(false)` when the second's.
            let mut decided: Option<(bool, &str, &str)> = None;
            let mut disjoint = false;
            for pair in x.iter().zip(&y) {
                match pair {
                    (Segment::Literal(l), Segment::Literal(m)) if l != m => disjoint = true,
                    (Segment::Literal(""), Segment::Param(_)) | (Segment::Param(_), Segment::Literal("")) => disjoint = true,
                    (Segment::Literal(l), Segment::Param(p)) if decided.is_none() => decided = Some((true, l, p)),
                    (Segment::Param(p), Segment::Literal(l)) if decided.is_none() => decided = Some((false, l, p)),
                    _ => {}
                }
            }
            match (disjoint, decided) {
                (true, _) => {}
                (false, Some((true, literal, param))) => pairs.push((
                    a,
                    b,
                    Shadow {
                        shadowed: second.name.clone(),
                        literal: literal.to_owned(),
                        param: param.to_owned(),
                    },
                )),
                (false, Some((false, ..))) => {
                    return Err(format!(
                        "{} is shadowed by the later {}: a literal must come before the parameter it meets",
                        first.name, second.name
                    ));
                }
                (false, None) => {
                    return Err(format!("{} and {} overlap, and no literal segment orders them", first.name, second.name));
                }
            }
        }
    }
    Ok(pairs)
}

/// After ruling out distinct v5 actions, compare affixed parameters as whole segments.
fn as_param(segment: Segment<'_>) -> Segment<'_> {
    match segment {
        Segment::Affixed(name, _) => Segment::Param(name),
        other => other,
    }
}

/// A catch-all consumes a nonempty remainder; incompatible fixed prefixes share no path.
fn catch_all_overlap(first: &[Segment<'_>], second: &[Segment<'_>]) -> bool {
    for (index, (a, b)) in first.iter().zip(second).enumerate() {
        match (a, b) {
            (Segment::Param(name), _) if name.starts_with('*') => {
                return second.get(index..) != Some(&[Segment::Literal("")][..]);
            }
            (_, Segment::Param(name)) if name.starts_with('*') => {
                return first.get(index..) != Some(&[Segment::Literal("")][..]);
            }
            (Segment::Literal(a), Segment::Literal(b)) if a != b => return false,
            (Segment::Literal(""), Segment::Param(_)) | (Segment::Param(_), Segment::Literal("")) => return false,
            _ => {}
        }
    }
    false
}

/// `Get` for `GET`, the surface's name tag (`Iceberg` for the table catalog, nothing for the
/// admin API), and each path word after the surface's prefix capitalised (a `{parameter}` as `By`
/// and its words), then the query value. Preserve the inner capitals of lowerCamelCase paths.
pub(super) fn type_name(method: &str, surface: &Surface, path: &str, query: Option<(&str, &str)>) -> Option<String> {
    let rest = path.strip_prefix(surface.prefix)?;
    let verb = method.to_ascii_lowercase();
    let mut words = vec![verb.as_str(), surface.tag];
    let mut parts = segments(rest).peekable();
    while let Some(segment) = parts.next() {
        match segment {
            Segment::Param(param) => {
                words.push("By");
                words.extend(param.strip_prefix('*').unwrap_or(param).split('_'));
            }
            Segment::Affixed(param, suffix) => {
                words.push("By");
                words.extend(param.split('_'));
                words.extend(suffix.split(['-', '_', '.', ':']));
            }
            Segment::Literal(text) if method == "POST" && path.starts_with("/rustfs/admin/v5/") && text.contains(':') => {
                if parts.peek().is_some() {
                    return None;
                }
                let (target, action) = text.split_once(':')?;
                if target.is_empty() || action.is_empty() {
                    return None;
                }
                words.extend([target, action]);
            }
            Segment::Literal(text) => words.extend(text.split(['-', '_', '.'])),
        }
    }
    words.extend(query.map(|(_, value)| value));
    let mut name = String::new();
    for word in words.into_iter().filter(|word| !word.is_empty()) {
        let mut chars = word.chars();
        let first = chars.next()?;
        if !first.is_ascii_alphanumeric() || !chars.as_str().chars().all(|c| c.is_ascii_alphanumeric()) {
            return None;
        }
        name.push(first.to_ascii_uppercase());
        name.push_str(chars.as_str());
    }
    name.starts_with(|c: char| c.is_ascii_uppercase()).then_some(name)
}

/// The file stem `check_op_file_shape.sh` expects: an underscore before every capital but the
/// first, then lowercase.
pub(super) fn snake(name: &str) -> String {
    let mut stem = String::new();
    for (index, c) in name.chars().enumerate() {
        if index > 0 && c.is_ascii_uppercase() {
            stem.push('_');
        }
        stem.push(c.to_ascii_lowercase());
    }
    stem
}

#[cfg(test)]
mod tests {
    use super::super::tests::{planned, refusal, templated};

    #[test]
    fn only_distinct_terminal_v5_actions_separate_parameter_routes() {
        let group = |path| {
            let mut route = templated("POST", path, &["group"]);
            route.minio_admin_alias = !path.starts_with("/rustfs/admin/v5/");
            route
        };
        let enable = || group("/rustfs/admin/v5/groups/{group}:enable");
        let disable = group("/rustfs/admin/v5/groups/{group}:disable");
        let plan = planned(vec![enable(), disable], &[]);
        assert_eq!(plan.declared.len(), 2);
        assert!(plan.declared.iter().all(|d| d.shadows.is_empty()));
        let mut same = templated("POST", "/rustfs/admin/v5/groups/{id}:enable", &["id"]);
        same.minio_admin_alias = false;
        let plain = group("/rustfs/admin/v5/groups/{group}");
        let old = [
            "/rustfs/admin/v3/groups/{group}:enable",
            "/rustfs/admin/v3/groups/{group}:disable",
        ];
        for routes in [vec![enable(), same], vec![enable(), plain], Vec::from(old.map(group))] {
            assert!(refusal(routes, &[]).contains("no literal segment orders them"));
        }
    }
}
