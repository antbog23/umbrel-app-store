# METADATA
# title: GitHub Actions supply chain
# description: In March 2026 attackers moved the version tags of popular actions to credential stealers.
# custom:
#   id: ANT-GHA
#   severity: HIGH
#   input:
#     selector:
#       - type: yaml
package user.workflows

import rego.v1

steps contains step if {
	some job in input.jobs
	some step in job.steps
}

# Composite actions keep their steps here.
steps contains step if some step in input.runs.steps

uses contains ref if {
	some step in steps
	ref := step.uses
}

uses contains ref if {
	some job in input.jobs
	ref := job.uses
}

finding(id, severity, msg) := result.new(sprintf("[%s %s] %s", [id, severity, msg]), {})

pinned(ref) if regex.match(`@[a-f0-9]{40}$`, ref)

pinned(ref) if regex.match(`^docker://.+@sha256:[a-f0-9]{64}$`, ref)

pinned(ref) if startswith(ref, "./")

deny contains finding("ANT-GHA-001", "HIGH", sprintf("action is not pinned to a commit: %s", [ref])) if {
	some ref in uses
	not pinned(ref)
}

triggers contains name if {
	is_object(input.on)
	some name, _ in input.on
}

triggers contains name if {
	is_array(input.on)
	some name in input.on
}

triggers contains input.on if is_string(input.on)

deny contains finding("ANT-GHA-002", "HIGH", sprintf("%s runs with repository secrets on outside contributions", [name])) if {
	some name in triggers
	name in {"pull_request_target", "workflow_run"}
}

deny contains finding("ANT-GHA-003", "MEDIUM", "no top-level permissions block, or it grants write-all") if {
	input.jobs
	unbounded
}

unbounded if not input.permissions

unbounded if input.permissions == "write-all"

deny contains finding("ANT-GHA-004", "HIGH", "a run step pastes event text into the shell, so its author can run commands") if {
	some step in steps
	regex.match(`\$\{\{\s*github\.(event\.[\w.\[\]*]*(title|body|message|name|ref|label|email)|head_ref)`, step.run)
}

deny contains finding("ANT-GHA-005", "HIGH", "a run step pipes a download into a shell") if {
	some step in steps
	regex.match(`(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba|da|z)?sh\b`, step.run)
}
