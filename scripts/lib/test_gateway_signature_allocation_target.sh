#!/usr/bin/env bash

# Sourced by the consolidation self-test. The process-wide allocation observer must execute
# through its standalone main, with no libtest monitor and no silently disabled Cargo target.

mut_gateway_signature_field() {
    python3 - "$1" "$2" <<'PYEOF'
from pathlib import Path
import sys
path = Path("crates/gateway/Cargo.toml")
source = path.read_text()
entry = 'name = "signature_text_allocations"\npath = "tests/signature_text_allocations.rs"\nharness = false\n'
assert source.count(entry) == 1, "signature allocation target drifted"
old, new = sys.argv[1:]
replacement = entry.replace(old, new) if old else entry + new + "\n"
path.write_text(source.replace(entry, replacement, 1))
PYEOF
}
mut_gateway_signature_disabled() { mut_gateway_signature_field '' 'test = false'; }
mut_gateway_signature_libtest() { mut_gateway_signature_field 'harness = false' 'harness = true'; }
mut_gateway_signature_feature_gated() { mut_gateway_signature_field '' 'required-features = ["server"]'; }
mut_gateway_signature_explicit_test() { mut_gateway_signature_field '' 'test = true'; }
expect_pass 'the standalone signature allocation target admits an explicit active test flag' mut_gateway_signature_explicit_test
for mutation in disabled libtest feature_gated; do
    expect_fail "the signature allocation target rejects $mutation" "mut_gateway_signature_$mutation" \
        'targets must be active with the declared harness mode and no required features'
done

mut_gateway_signature_omitted() {
    python3 - <<'PYEOF'
from pathlib import Path
path = Path("crates/gateway/Cargo.toml")
source = path.read_text()
entry = '[[test]]\nname = "signature_text_allocations"\npath = "tests/signature_text_allocations.rs"\nharness = false\n'
assert source.count(entry) == 1, "signature allocation target drifted"
path.write_text(source.replace(entry, "", 1))
PYEOF
}
expect_fail 'the standalone signature allocation target cannot be omitted' mut_gateway_signature_omitted \
    'must declare exactly the integration and socket_timing'

mut_gateway_signature_source() {
    python3 - "$1" "$2" <<'PYEOF'
from pathlib import Path
import sys
path = Path("crates/gateway/tests/signature_text_allocations.rs")
source = path.read_text()
old, new = sys.argv[1:]
assert source.count(old) == 1, "signature allocation entry drifted"
path.write_text(source.replace(old, new, 1))
PYEOF
}
mut_gateway_signature_missing_authorizer() {
    mut_gateway_signature_source '    n_fallible_closure_routes_add_no_allocation();' ''
}
expect_fail 'the allocation main must run the authorizer comparison' mut_gateway_signature_missing_authorizer \
    'signature allocation main must execute the complete allocation suite'
mut_gateway_signature_no_entry() { mut_gateway_signature_source 'fn main()' 'fn unused_main()'; }
mut_gateway_signature_empty_entry() { mut_gateway_signature_source '    string_to_sign_owns_only_its_final_text();' ''; }
mut_gateway_signature_missing_candidates() {
    mut_gateway_signature_source '    candidate_storage_owns_only_selected_paths_and_method();' ''
}
expect_fail 'the signature allocation target cannot lose its main' mut_gateway_signature_no_entry \
    'signature allocation target must have exactly one main entry'
expect_fail 'a successful empty allocation main cannot bypass the assertions' mut_gateway_signature_empty_entry \
    'signature allocation main must execute the complete allocation suite'
expect_fail 'the signature allocation main cannot drop candidate storage assertions' mut_gateway_signature_missing_candidates \
    'signature allocation main must execute the complete allocation suite'

for check in fixed_names_cost_only_borrowed_lookup other_spellings_and_invalid_inputs_keep_their_meaning \
    an_empty_fixed_name_obeys_the_selected_policy repeated_fixed_names_keep_both_lines; do
    mut_gateway_header_missing_check() { mut_gateway_signature_source "    static_header_allocations::$check();" ''; }
    expect_fail "the allocation main cannot drop $check" mut_gateway_header_missing_check \
        'signature allocation main must execute the complete allocation suite'
done

mut_gateway_header_unexecuted_test() {
    cat >>crates/gateway/tests/static_header_allocations.rs <<'RUSTEOF'

#[test]
fn silently_unexecuted_header_test() {
    panic!("this assertion must not be silently omitted");
}
RUSTEOF
}
expect_fail 'the standalone header module cannot silently omit a libtest test' mut_gateway_header_unexecuted_test \
    'standalone signature allocation target may not declare unexecuted libtest tests'

for check in metadata_lookup_does_not_copy_its_parsed_name invalid_lookup_names_remain_absent \
    repeated_header_values_keep_their_order; do
    mut_gateway_dynamic_header_missing_check() { mut_gateway_signature_source "    header_lookup_allocations::$check();" ''; }
    expect_fail "the allocation main cannot drop $check" mut_gateway_dynamic_header_missing_check \
        'signature allocation main must execute the complete allocation suite'
done

mut_gateway_dynamic_header_unexecuted_test() {
    cat >>crates/gateway/tests/header_lookup_allocations.rs <<'RUSTEOF'

#[test]
fn silently_unexecuted_dynamic_header_test() {
    panic!("this assertion must not be silently omitted");
}
RUSTEOF
}
expect_fail 'the standalone dynamic header module cannot omit a libtest test' mut_gateway_dynamic_header_unexecuted_test \
    'standalone signature allocation target may not declare unexecuted libtest tests'

for check in c_gov_0001_the_synchronous_decision_path_allocates_nothing c_gov_0030_contended_decisions_allocate_nothing \
    c_gov_0013_a_million_addresses_do_not_grow_memory; do
    mut_gateway_governor_missing_check() { mut_gateway_signature_source "    governor_allocations::$check();" ''; }
    expect_fail "the allocation main cannot drop $check" mut_gateway_governor_missing_check \
        'signature allocation main must execute the complete allocation suite'
done

mut_gateway_governor_unexecuted_test() {
    cat >>crates/gateway/tests/governor_allocations.rs <<'RUSTEOF'

#[test]
fn silently_unexecuted_governor_test() {
    panic!("this assertion must not be silently omitted");
}
RUSTEOF
}
expect_fail 'the standalone governor module cannot omit a libtest test' mut_gateway_governor_unexecuted_test \
    'standalone signature allocation target may not declare unexecuted libtest tests'

mut_gateway_governor_warmed_pages() {
    python3 - <<'PYEOF'
from pathlib import Path
path = Path("crates/gateway/tests/signature_text_allocations.rs")
source = path.read_text()
old = '    governor_allocations::c_gov_0013_a_million_addresses_do_not_grow_memory();\n    string_to_sign_owns_only_its_final_text();'
new = '    string_to_sign_owns_only_its_final_text();\n    governor_allocations::c_gov_0013_a_million_addresses_do_not_grow_memory();'
assert source.count(old) == 1, "cold governor probe order drifted"
path.write_text(source.replace(old, new, 1))
PYEOF
}
expect_fail 'the governor RSS probe must precede allocator warmup fixtures' mut_gateway_governor_warmed_pages \
    'signature allocation main must execute the complete allocation suite'

mut_gateway_signature_unexecuted_test() {
    cat >>crates/gateway/tests/signature_text_allocations.rs <<'RUSTEOF'

#[test]
fn silently_unexecuted() {
    panic!("this assertion must not be silently omitted");
}
RUSTEOF
}
expect_fail 'a standalone allocation target cannot silently omit a libtest test' mut_gateway_signature_unexecuted_test \
    'standalone signature allocation target may not declare unexecuted libtest tests'
