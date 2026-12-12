#!/usr/bin/env bash
set -euo pipefail

# Keep the supported compiler, documentation and CI aligned with rust-toolchain.toml.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${GATEWAY_CHECK_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"

source "${SCRIPT_DIR}/lib/python.sh"
PYTHON="$(gateway_python check_rust_toolchain_msrv)" || exit 1
if ! command -v ruby >/dev/null 2>&1; then
    printf 'check_rust_toolchain_msrv: required command is missing: ruby\n' >&2
    exit 1
fi

TOOLCHAIN_CONTRACT="$("$PYTHON" - "$REPO_ROOT" <<'PY'
from pathlib import Path
import re
import subprocess
import sys
import tomllib

root = Path(sys.argv[1])
required = ("Cargo.toml", "rdma/Cargo.toml", "rust-toolchain.toml", "scripts/read-rust-toolchain.sh",
            "README.md", "docs/msrv.md", ".github/workflows/ci.yml")
for name in required:
    if not (root / name).is_file():
        raise SystemExit(f"check_rust_toolchain_msrv: required input is missing: {name}")

try:
    toolchain = tomllib.loads((root / "rust-toolchain.toml").read_text())
    manifests = subprocess.check_output(
        ["git", "-C", str(root), "ls-files", "-z", "--", "Cargo.toml", "*/Cargo.toml"], text=True
    ).split("\0")
    for name in filter(None, manifests):
        cargo = tomllib.loads((root / name).read_text())
        for package in (cargo.get("package", {}), cargo.get("workspace", {}).get("package", {})):
            if "rust-version" in package:
                raise SystemExit(f"check_rust_toolchain_msrv: {name} must omit rust-version metadata")
except (OSError, subprocess.CalledProcessError, tomllib.TOMLDecodeError) as error:
    raise SystemExit(f"check_rust_toolchain_msrv: cannot read compiler contracts: {error}") from error

channel = toolchain.get("toolchain", {}).get("channel")
if not isinstance(channel, str) or re.fullmatch(r"1\.[0-9]+\.[0-9]+", channel) is None:
    raise SystemExit("check_rust_toolchain_msrv: rust-toolchain.toml must pin one exact stable channel")

expected_components = {"rustfmt", "clippy", "rust-src", "rust-analyzer"}
components = toolchain.get("toolchain", {}).get("components")
if not isinstance(components, list) or set(components) != expected_components or len(components) != len(expected_components):
    raise SystemExit("check_rust_toolchain_msrv: rust-toolchain components drifted")

readme = (root / "README.md").read_text()
for fact in (f"MSRV-{channel}", f"**MSRV: {channel}.**", f"**Development toolchain: {channel}**"):
    if fact not in readme:
        raise SystemExit(f"check_rust_toolchain_msrv: README is missing {fact!r}")

msrv_doc = (root / "docs/msrv.md").read_text()
if f"**MSRV = {channel}**" not in msrv_doc or f"The workspace pins Rust {channel} for development" not in msrv_doc:
    raise SystemExit("check_rust_toolchain_msrv: docs/msrv.md does not match the compiler contract")
print(channel, ", ".join(components))
PY
)"
CHANNEL="${TOOLCHAIN_CONTRACT%% *}"
TOOLCHAIN_COMPONENTS="${TOOLCHAIN_CONTRACT#* }"
output="$(mktemp)"
trap 'rm -f "$output"' EXIT
GITHUB_OUTPUT="$output" bash "$REPO_ROOT/scripts/read-rust-toolchain.sh" --github-output
if [[ "$(cat "$output")" != "channel=$CHANNEL" ]]; then
    printf '%s\n' 'check_rust_toolchain_msrv: CI channel output must match rust-toolchain.toml' >&2
    exit 1
fi

ruby -ryaml - "$REPO_ROOT/.github/workflows" "$TOOLCHAIN_COMPONENTS" <<'RUBY'
def require_contract(condition, message)
  abort("check_rust_toolchain_msrv: #{message}") unless condition
end

begin
  workflow_files = Dir.glob(File.join(ARGV.fetch(0), "*.yml")).sort
  require_contract(!workflow_files.empty?, "no workflow files found")
  channel_output = '${{ steps.gateway-rust.outputs.channel }}'
  resolver_command = "bash scripts/read-rust-toolchain.sh --github-output"
  toolchain_action = %r{\Adtolnay/rust-toolchain@}
  forbidden = ["if", "continue-on-error"]
  require_contract(workflow_files.any? { |file| File.basename(file) == "maintenance.yml" }, "missing maintenance workflow")
  nightly_jobs = [["ci.yml", "gateway-tsan"], ["fuzz-nightly.yml", "fuzz"]]
  action_pins = Hash.new { |hash, repo| hash[repo] = {} }

  workflow_files.each do |path|
    name = File.basename(path)
    workflow = YAML.safe_load(File.read(path), permitted_classes: [], permitted_symbols: [], aliases: false)
    require_contract(workflow.is_a?(Hash), "#{name} must be a mapping")
    jobs = workflow.fetch("jobs")
    require_contract(jobs.is_a?(Hash), "#{name} jobs must be a mapping")
    env = workflow.fetch("env", {})

    if name == "maintenance.yml"
      msrv_job = jobs.fetch("msrv")
      require_contract(msrv_job.is_a?(Hash) && (msrv_job.keys & forbidden).empty?,
                       "CI msrv job must always run and fail closed")
      steps = msrv_job.fetch("steps")
      require_contract(steps.is_a?(Array) && steps.all? { |step| step.is_a?(Hash) },
                       "CI msrv steps must be mappings")
      check = steps.select { |step| step["run"] == "cargo check --workspace --all-targets" }
      require_contract(check.length == 1 && (check.first.keys & forbidden).empty?,
                       "CI msrv job must compile the whole workspace exactly once and fail closed")
    end

    jobs.each do |id, job|
      next unless job.is_a?(Hash) && job["steps"].is_a?(Array)
      steps = job.fetch("steps").select { |step| step.is_a?(Hash) }
      location = "#{name} job #{id}"
      installers = steps.select { |step| step.fetch("uses", "").match?(toolchain_action) }
      if %w[ci.yml maintenance.yml].include?(name) && steps.any? { |step| step["run"].to_s.include?("cargo") }
        require_contract(installers.length == 1, "#{location} runs cargo without exactly one toolchain action")
      end

      steps.each do |step|
        uses = step["uses"]
        next unless uses.is_a?(String)

        pin = uses.match(%r{\A([^@\s]+)@([0-9a-f]{40})\z})
        require_contract(pin, "#{location} uses unpinned action #{uses.inspect}")
        repo = pin[1].split("/").first(2).join("/")
        previous = action_pins[repo]
        require_contract(previous.empty? || previous.key?(pin[2]), "GitHub Action #{repo} pins drifted across workflows")
        previous[pin[2]] = location
      end

      installers.each do |step|
        inputs = step["with"]
        require_contract(inputs.is_a?(Hash) && inputs.key?("toolchain"),
                         "#{location} omits the explicit toolchain input")
        requested = inputs.fetch("toolchain").to_s
        if nightly_jobs.include?([name, id])
          if (reference = requested.match(/\A\$\{\{\s*env\.([A-Z0-9_]+)\s*\}\}\z/))
            requested = env.fetch(reference[1]).to_s
          end
          require_contract(requested.match?(/\Anightly-[0-9]{4}-[0-9]{2}-[0-9]{2}\z/),
                           "#{location} must pin a dated nightly")
          next
        end

        require_contract(requested == channel_output,
                         "#{location} installs #{requested.inspect} instead of the channel from rust-toolchain.toml")
        selectors = steps.select { |candidate| candidate["id"] == "gateway-rust" }
        selector = selectors.first
        require_contract(selectors.length == 1 && selector["run"] == resolver_command &&
                         (selector.keys & forbidden).empty? && (step.keys & forbidden).empty? &&
                         steps.index(selector) < steps.index(step),
                         "#{location} must resolve the channel before installing Rust")
      end

      next unless [name, id] == ["maintenance.yml", "bootstrap"]
      command = steps.index do |step|
        step.fetch("run", "").match?(/^\s*scripts\/ci_budget\.sh \d+ "[^"]+" cargo xtask bootstrap\s*$/)
      end
      require_contract(command && installers.length == 1 && steps.index(installers.first) < command &&
                       installers.first.fetch("with") == {
                         "toolchain" => channel_output, "components" => ARGV.fetch(1)
                       },
                       "bootstrap must provision every rust-toolchain.toml component before measurement")
    end
  end
rescue KeyError, Psych::Exception => error
  abort("check_rust_toolchain_msrv: invalid CI workflow: #{error.message}")
end
RUBY
