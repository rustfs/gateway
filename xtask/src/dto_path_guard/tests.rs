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

//! Unit tests for the DTO path guard.
//!
//! Responsible for: parser-backed path and macro token-tree rejection fixtures.
//! NOT responsible for: the shell mount check or git-backed source enumeration.
//! Upstream: `dto_path_guard.rs`. Downstream: `cargo test -p xtask`.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{Guard, SourceMode, check_file, source_mode_for};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Tree(PathBuf);

impl Tree {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "gateway-dto-path-guard-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("temp tree");
        Tree(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn issues(tree: &Tree, relative: &str, source: &str) -> Vec<String> {
    issues_in_mode(tree, relative, source, source_mode_for(relative))
}

fn issues_in_mode(tree: &Tree, relative: &str, source: &str, mode: SourceMode) -> Vec<String> {
    let file = syn::parse_file(source).expect("test fixture must parse as Rust");
    let mut guard = Guard {
        root: tree.path().to_path_buf(),
        issues: Vec::new(),
        seen: HashSet::new(),
        mounted: Vec::new(),
        local_macros: HashSet::new(),
    };
    check_file(&mut guard, relative, &file, mode);
    guard.issues
}

fn assert_contains(issues: &[String], fragment: &str) {
    assert!(
        issues.iter().any(|issue| issue.contains(fragment)),
        "expected `{fragment}` in {issues:#?}"
    );
}

#[test]
fn rejects_escaping_absolute_duplicate_and_unreadable_paths() {
    let tree = Tree::new();
    let cases = [
        ("#[path = \"/tmp/outside\"]\nmod pwn;\n", "is an absolute path"),
        ("#[path = \"C:/outside.rs\"]\nmod pwn;\n", "is an absolute path"),
        (
            "#[path = \"../../../outside.rs\"]\nmod pwn;\n",
            "resolves to outside.rs, outside the crate directory crates/types",
        ),
        (
            "#\n[path = \"../../../outside.rs\"]\nmod pwn;\n",
            "resolves to outside.rs, outside the crate directory crates/types",
        ),
        (
            "#[\u{200e}path = \"../../../outside.rs\"]\nmod pwn;\n",
            "resolves to outside.rs, outside the crate directory crates/types",
        ),
        (
            "#[/* comment */ path /* why */ = \"../../../outside.rs\"]\nmod pwn;\n",
            "resolves to outside.rs, outside the crate directory crates/types",
        ),
        (
            "/* #[path = \"local.rs\"] */ #[path = \"../../../outside.rs\"]\nmod pwn;\n",
            "resolves to outside.rs, outside the crate directory crates/types",
        ),
        (
            "#[allow(unused_attributes)]\n#[path = \".\"]\n#[path = \"a/b/c\"]\nmod pwn {}\n",
            "duplicates another #[path]",
        ),
        ("#[path = r\"../../../outside.rs\"]\nmod pwn;\n", "cannot be resolved by this guard"),
        (
            "#[r#path = \"../../../outside.rs\"]\nmod pwn;\n",
            "resolves to outside.rs, outside the crate directory crates/types",
        ),
        (
            "#[cfg_attr(all(), path = \"../../../outside.rs\")]\nmod pwn;\n",
            "cannot be resolved by this guard",
        ),
        (
            "#[cfg_attr(all(), cfg_attr(any(), r#path = \"../../../outside.rs\"))]\nmod pwn;\n",
            "cannot be resolved by this guard",
        ),
        ("mod pwn { #![path = \"/dev/null\"] }\n", "cannot be resolved by this guard"),
        (
            "macro_rules! m { () => { #[path = \"../../../outside.rs\"] mod pwn; }; } m!();\n",
            "inside a macro token tree",
        ),
        (
            "macro_rules! m { () => { #[cfg_attr(all(), path = \"../../../outside.rs\")] mod pwn; }; } m!();\n",
            "inside a macro token tree",
        ),
    ];
    for (source, fragment) in cases {
        let issues = issues(&tree, "crates/types/src/lib.rs", source);
        assert!(!issues.is_empty(), "fixture should fail: {source}");
        assert_contains(&issues, fragment);
    }
}

#[test]
fn accepts_legal_mounts_scoped_attributes_and_safe_macro_patterns() {
    let tree = Tree::new();
    for source in [
        "#[path = \"../generated/./ops/../lib.rs\"]\nmod dto;\n",
        "#[path = \"..\"]\nmod at_root { mod child; }\n",
        "#[path::route(allow)] mod dto {}\n",
        "#[cfg_attr(all(), serde(path = \"local.rs\"))] mod dto {}\n",
        "macro_rules! define_tests { ($name:ident) => { mod $name { #[test] fn t() {} } }; } define_tests!(one);\n",
        "macro_rules! meta { ($(#[$m:meta])*) => { $(#[$m])* struct S; }; }\n",
        "macro_rules! doc_attr { ($name:ident) => { #[doc = concat!(\"x\", stringify!($name))] struct $name; }; } doc_attr!(A);\n",
        "quote! { #(#[#attrs])* fn f() {} }\n",
        "use quote::{format_ident, quote};\nfn f() { let _ = quote! { #(#[#attrs])* fn g() {} }; }\n",
        "use super::*;\nuse quote::quote;\nfn f() { let _ = quote! { #(#[#attrs])* fn g() {} }; }\n",
        "use super::quote;\nuse quote::quote;\nfn f() { let _ = quote! { #(#[#attrs])* fn g() {} }; }\n",
        "use super::{quote, string_list};\nfn quote(value: &str) -> String { value.to_string() }\n",
        "pub fn f() { let r#mod = 1u8; assert_eq!(r#mod, 1); }\n",
    ] {
        let issues = issues(&tree, "crates/types/src/lib.rs", source);
        assert!(issues.is_empty(), "legal fixture failed: {source}\n{issues:#?}");
    }
}

#[test]
fn fails_closed_when_source_enumeration_fails() {
    let tree = Tree::new();
    let error = super::run(tree.path()).expect_err("a non-git tree must not pass vacuously");
    assert!(error.contains("git source enumeration failed"), "{error}");
}

#[test]
fn ignores_path_text_in_comments_and_strings() {
    let tree = Tree::new();
    for source in [
        "// #[path = \"../../../outside.rs\"]\nfn f() {}\n",
        "/* #[path = \"../../../outside.rs\"] */\nfn f() {}\n",
        "#[doc = r#\"#[path = \\\"../../../outside.rs\\\"]\"#] mod dto {}\n",
        "const _: &str = \"#[path = \\\"../../../outside.rs\\\"]\";\n",
    ] {
        let issues = issues(&tree, "crates/types/src/lib.rs", source);
        assert!(issues.is_empty(), "comment or string fixture failed: {source}\n{issues:#?}");
    }
}

#[test]
fn tracks_crate_root_inline_bases() {
    let tree = Tree::new();
    let issues = issues(
        &tree,
        "crates/types/src/bin/mytool.rs",
        "mod inner { #[path = \"../../../../outside.rs\"] mod pwn; }\n",
    );
    assert_contains(&issues, "resolves to crates/outside.rs, outside the crate directory crates/types");
}

#[test]
fn rejects_structural_macro_synthesis() {
    let tree = Tree::new();
    for source in [
        "macro_rules! forge { ($h:tt, $a:tt) => { $h $a mod pwn; }; } forge!(#, [path = \"/dev/null\"]);\n",
        "macro_rules! rep { ($($x:tt)*) => { $($x)#* mod pwn; }; }\n",
        "macro_rules! emit { ($($t:tt)*) => { $($t)* }; } emit!($(#[$a])* => pwn);\n",
        "macro_rules! m { ($a:meta) => { #[$a] mod pwn; }; } m!(path = \"../../../outside.rs\");\n",
        "macro_rules! m { ($a:meta) => { #[cfg_attr(all(), $a)] mod pwn; }; } m!(path = \"../../../outside.rs\");\n",
        "macro_rules! m { ($a:meta) => { #$a mod pwn; }; } m!(path = \"../../../outside.rs\");\n",
        "macro_rules! m { ($($t:tt)*) => { $($t)* }; } m!(#[foo(mod pwn)]);\n",
        "quote! { #[path = \"/dev/null\"] mod pwn; }\n",
        "fn f() { evil! { #[path = \"../../../outside.rs\"] mod pwn; } }\n",
        "const _: () = { evil! { mod pwn; } };\n",
        "macro_rules! m { () => { #[r#cfg_attr(all(), path = \"../../../outside.rs\")] mod pwn; }; } m!();\n",
        r#"macro_rules! forge { ($a:meta) => { #[cfg_attr(all(), cfg_attr(any(), a(r#r"\"")), $a, cfg_attr(any(), b("\"")))] mod pwn; }; } forge!(path = "/dev/null");"#,
        "make!(forge, ($a:meta) => { #[$a] mod pwn; });\n",
        "macro_rules! forge { ($a:meta) => { #[cfg_attr(all(), cfg_attr(any(), a(r#r\"\\\"\")), $a, cfg_attr(any(), b(\"\\\"\")))] fn f() {} }; } forge!(path = \"/dev/null\");\n",
        "macro_rules! quote { ($h:tt $i:tt $a:tt $n:ident) => { $h $a mod $n; }; } quote!(# (unused) [path = \"../../../outside.rs\"] pwn);\n",
        "macro_rules! forge_impl { ($h:tt $i:tt $a:tt $n:ident) => { $h $a mod $n; }; } use forge_impl as quote; quote!(# (unused) [path = \"../../../outside.rs\"] pwn);\n",
        "macro_rules! forge_impl { ($h:tt $i:tt $a:tt $n:ident) => { $h $a mod $n; }; } pub use forge_impl as quote;\n",
        "extern crate evil as quote; quote!(# (unused) [path = \"../../../outside.rs\"] pwn);\n",
        r#"macro_rules! make_quote {
    () => { macro_rules! quote { ($h:tt $i:tt $a:tt $n:ident) => { $h $a mod $n; }; }; };
}
make_quote!();
quote!(# (unused) [path = "../../../outside.rs"] pwn);
"#,
        r#"macro_rules! forge_impl { ($h:tt $i:tt $a:tt $n:ident) => { $h $a mod $n; }; } macro_rules! make_alias { () => { use forge_impl as quote; }; } make_alias!(); quote!(# (unused) [path = "../../../outside.rs"] pwn);"#,
        "macro_rules! inc { () => { include!(\"../../../outside.rs\"); }; } inc!();\n",
        "macro_rules! pass { ($($t:tt)*) => { $($t)* }; } pass! { include!(\"../../../outside.rs\"); }\n",
        "macro_rules! invoke { ($p:ident, $arg:literal) => { $p!($arg); }; } invoke!(include, \"../../../outside.rs\");\n",
        "macro_rules! make_alias { ($p:ident) => { use std::$p as inc; }; } make_alias!(include); inc!(\"../../../outside.rs\");\n",
    ] {
        let issues = issues(&tree, "crates/types/src/lib.rs", source);
        assert!(!issues.is_empty(), "macro fixture should fail: {source}");
    }
}

#[test]
fn rejects_zero_macro_lexer_desync_examples() {
    let tree = Tree::new();
    let issues = issues(
        &tree,
        "crates/types/src/lib.rs",
        "mod a { mod b { mod c { #[cfg_attr(any(), a(1e+_1r#r\"\\\"))] fn x() {} } } } // \" ))]\n#[path = \"../../../outside.rs\"] mod pwn;\n",
    );
    assert_contains(&issues, "outside the crate directory");
}

#[test]
fn normal_module_file_uses_stem_base_only() {
    let tree = Tree::new();
    let issues = issues(&tree, "crates/types/src/foo.rs", "mod outer { #[path = \"../../../x.rs\"] mod inner; }\n");
    assert!(issues.is_empty(), "normal module file false positive: {issues:#?}");
}

#[test]
fn path_mounted_file_uses_parent_directory_base() {
    let tree = Tree::new();
    let issues = issues_in_mode(
        &tree,
        "crates/types/child.rs",
        "mod outer { #[path = \"../../outside.rs\"] mod inner; }\n",
        SourceMode::PathMounted,
    );
    assert_contains(&issues, "resolves to crates/outside.rs, outside the crate directory crates/types");
}

#[cfg(unix)]
#[test]
fn rejects_symlink_traversal_outside_crate_without_parent_climb() {
    use std::os::unix::fs::symlink;
    let tree = Tree::new();
    fs::create_dir_all(tree.path().join("crates/types/src")).expect("source dir");
    symlink("../../outsidepkg", tree.path().join("crates/types/outside")).expect("symlink");
    let issues = issues(&tree, "crates/types/src/lib.rs", "#[path = \"../outside/foo.rs\"] mod pwn;\n");
    assert_contains(&issues, "leaves the crate directory crates/types without an allowed mount");
}

#[cfg(unix)]
#[test]
fn rejects_dto_mount_through_the_core_generated_symlink() {
    use std::os::unix::fs::symlink;
    let tree = Tree::new();
    fs::create_dir_all(tree.path().join("crates/core/src")).expect("core src");
    fs::create_dir_all(tree.path().join("generated")).expect("generated");
    symlink("../../generated", tree.path().join("crates/core/generated")).expect("core mount");
    let rejected = issues(&tree, "crates/core/src/lib.rs", "#[path = \"../generated/dto/flat.rs\"] mod dto;\n");
    assert_contains(&rejected, "generated/dto is only mounted through crates/types/generated");
    let allowed = issues(
        &tree,
        "crates/core/src/lib.rs",
        "#[path = \"../generated/codec/ops/mod.rs\"] mod codec;\n",
    );
    assert!(allowed.is_empty(), "core generated codec mount failed: {allowed:#?}");
}

#[test]
fn rejects_inline_path_mounting_an_excluded_crate_directory() {
    let tree = Tree::new();
    let issues = issues(&tree, "crates/types/src/lib.rs", "#[path = \"../tests\"] mod tests { mod helper; }\n");
    assert_contains(&issues, "mounts excluded crate directory crates/types/tests");
}

#[test]
fn include_paths_allow_generated_but_reject_other_escapes() {
    let tree = Tree::new();
    let allowed = issues(
        &tree,
        "crates/types/src/scalar/upload_id.rs",
        "include!(\"../../../../generated/upload_id_contracts.rs\");\n",
    );
    assert!(allowed.is_empty(), "generated include failed: {allowed:#?}");
    let escaped = issues(&tree, "crates/types/src/lib.rs", "include!(\"../../../outside.rs\");\n");
    assert_contains(&escaped, "outside the crate directory crates/types and the generated tree");
    let dto = issues(&tree, "crates/types/src/lib.rs", "include!(\"../../../generated/dto/flat.rs\");\n");
    assert_contains(&dto, "generated/dto is only mounted through crates/types/generated");
    for spelling in [
        "use std::include as inc;\ninc!(\"../../../outside.rs\");\n",
        "use include as inc;\ninc!(\"../../../outside.rs\");\n",
    ] {
        let alias = issues(&tree, "crates/types/src/lib.rs", spelling);
        assert_contains(&alias, "include! alias on line 1 cannot be resolved by this guard");
    }
    let above = issues(&tree, "crates/types/src/lib.rs", "include!(\"../../types/src/extra.rs\");\n");
    assert_contains(&above, "steps above the crate directory crates/types and comes back in by name");
}

#[cfg(unix)]
#[test]
fn rejects_steps_out_of_a_symlink_mount() {
    use std::os::unix::fs::symlink;
    let tree = Tree::new();
    let generated = tree.path().join("crates/types/generated");
    fs::create_dir_all(generated.parent().expect("parent")).expect("crate dir");
    fs::create_dir_all(tree.path().join("generated/dto")).expect("generated dir");
    symlink("../../generated/dto", &generated).expect("symlink");
    let issues = issues(
        &tree,
        "crates/types/src/lib.rs",
        "#[path = \"../generated\"]\nmod inline { #[path = \"../error_codes.rs\"] mod child; }\n",
    );
    assert_contains(&issues, "steps back out of the symlink crates/types/generated");
}
