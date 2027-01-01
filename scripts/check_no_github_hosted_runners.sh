#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# check_no_github_hosted_runners.sh
#
# WHAT THIS CHECKS
#   Every job in .github/workflows uses an approved runner label, declares a
#   timeout, and installs its required host tools.
#   A workflow that listens to pull_request must cancel superseded runs.
#
# WHY
#   Keep routine checks off the org queue without moving specialized or
#   timing-sensitive jobs to a different host class.
#
# HOW TO EXEMPT
#   Only the listed workflow/job pairs run on ubuntu-latest. All other
#   jobs must use an org self-hosted label.
#
# USAGE
#   scripts/check_no_github_hosted_runners.sh
# =============================================================================

ROOT="${GATEWAY_CHECK_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
WORKFLOWS="$ROOT/.github/workflows"

if [[ ! -d "$WORKFLOWS" ]]; then
    printf 'ERROR: .github/workflows is missing\n' >&2
    exit 1
fi

# `while read` rather than `mapfile`: macOS ships bash 3.2, which has no `mapfile`.
workflow_files=()
while IFS= read -r workflow; do
    workflow_files+=("$workflow")
done < <(find "$WORKFLOWS" -maxdepth 1 -type f -name '*.yml' | sort)
if [[ "${#workflow_files[@]}" -eq 0 ]]; then
    printf 'ERROR: .github/workflows contains no workflow files\n' >&2
    exit 1
fi

ruby -ryaml - "${workflow_files[@]}" <<'RUBY'
ALLOWED = %w[sm-standard-2 sm-standard-4 dind-sm-standard-2].freeze
HOSTED_JOBS = {
  "ci.yml" => %w[
    static clippy docs examples workspace-tests workspace-tests-2 workspace-tests-3 dto-packaged-paths
    external-payload-tests persistence-goldens signing-suite test
  ],
  "known-diffs-review.yml" => %w[review],
  "model-drift.yml" => %w[drift],
  "maintenance.yml" => %w[
    repository msrv target-consolidation-self-test quirk-ledger-self-test
    quirk-ledger-self-test-2 quirk-ledger-self-test-3 dto-compiler-self-test error-status-self-test
  ]
}.freeze
INSTALL = "scripts/ci_install_host_tools.sh"

def abort_check(message)
  abort("ERROR: #{message}")
end

def triggers_of(workflow)
  workflow["on"] || workflow[true]
end

def pull_request?(triggers)
  case triggers
  when Hash
    triggers.key?("pull_request") || triggers.key?(:pull_request)
  when Array
    triggers.include?("pull_request")
  else
    triggers == "pull_request"
  end
end

ARGV.each do |path|
  workflow = YAML.load_file(path)
  abort_check("#{path} did not parse as a workflow mapping") unless workflow.is_a?(Hash)
  relative = path.sub(%r{\A.*/\.github/workflows/}, ".github/workflows/")
  jobs = workflow["jobs"]
  abort_check("#{relative} has no jobs") unless jobs.is_a?(Hash) && !jobs.empty?

  if pull_request?(triggers_of(workflow))
    concurrency = workflow["concurrency"]
    cancel = concurrency.is_a?(Hash) ? concurrency["cancel-in-progress"] : nil
    unless cancel == true || cancel == "${{ github.event_name == 'pull_request' }}"
      abort_check("#{relative} listens to pull_request but does not cancel superseded pull-request runs")
    end
  end

  jobs.each do |job_id, job|
    abort_check("#{relative} job #{job_id} must be a mapping") unless job.is_a?(Hash)
    runner = job["runs-on"]
    allowed = HOSTED_JOBS.fetch(File.basename(path), []).include?(job_id) ? ["ubuntu-latest"] : ALLOWED
    unless allowed.include?(runner)
      abort_check(
        "#{relative} job #{job_id} runs on #{runner.inspect}; " \
        "use one of: #{allowed.join(', ')}"
      )
    end
    timeout = job["timeout-minutes"]
    unless timeout.is_a?(Integer) && timeout.positive?
      abort_check("#{relative} job #{job_id} must declare a positive integer timeout-minutes")
    end
    steps = job["steps"]
    abort_check("#{relative} job #{job_id} must declare steps") unless steps.is_a?(Array)
    next if relative == ".github/workflows/ci.yml" && job_id == "test"

    installs = steps.count do |step|
      step.is_a?(Hash) && step["run"].to_s.include?(INSTALL)
    end
    unless installs == 1
      abort_check("#{relative} job #{job_id} must run #{INSTALL} exactly once")
    end
  end
end
RUBY

printf 'OK: every workflow job uses an approved runner\n'
