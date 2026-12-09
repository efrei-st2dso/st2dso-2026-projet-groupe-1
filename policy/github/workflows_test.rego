package github_test

import rego.v1

import data.github

sha := "d23441a48e516b6c34aea4fa41551a30e30af803"

safe := {
	"on": {"pull_request": {"branches": ["main"]}},
	"permissions": {"contents": "read"},
	"jobs": {
		"checks": {
			"runs-on": "ubuntu-24.04",
			"timeout-minutes": 10,
			"steps": [
				{"uses": concat("@", ["actions/checkout", sha]), "with": {"persist-credentials": false}},
				{"uses": "./.github/actions/local"},
				{"run": "echo ok"},
			],
		},
		"deploy": {
			"runs-on": "ubuntu-24.04",
			"timeout-minutes": 10,
			"environment": "production",
			"permissions": {"contents": "read", "id-token": "write"},
			"steps": [{"run": "echo deploy"}],
		},
	},
}

test_safe_workflow_passes if {
	count(github.deny) == 0 with input as safe
}

test_missing_root_permissions_is_denied if {
	workflow := object.remove(safe, ["permissions"])
	"Le workflow doit déclarer des permissions minimales au niveau racine" in github.deny with input as workflow
}

test_pull_request_target_is_denied if {
	workflow := object.union(safe, {"on": ["push", "pull_request_target"]})
	"pull_request_target exécute du code non fiable avec les secrets : interdit" in github.deny with input as workflow
}

test_yaml11_on_key_is_read if {
	workflow := object.union(object.remove(safe, ["on"]), {"true": "pull_request_target"})
	"pull_request_target exécute du code non fiable avec les secrets : interdit" in github.deny with input as workflow
}

test_tag_reference_is_denied if {
	workflow := json.patch(safe, [{"op": "replace", "path": "/jobs/checks/steps/0/uses", "value": "actions/checkout@v6"}])
	"Job checks : action non épinglée par SHA complet (actions/checkout@v6)" in github.deny with input as workflow
}

test_checkout_must_not_persist_credentials if {
	workflow := json.patch(safe, [{"op": "remove", "path": "/jobs/checks/steps/0/with"}])
	"Job checks : actions/checkout doit fixer persist-credentials: false" in github.deny with input as workflow
}

test_oidc_without_environment_is_denied if {
	workflow := json.patch(safe, [{"op": "remove", "path": "/jobs/deploy/environment"}])
	"Job deploy : id-token: write exige un environment protégé" in github.deny with input as workflow
}

test_workflow_level_oidc_is_denied if {
	workflow := object.union(safe, {"permissions": {"contents": "read", "id-token": "write"}})
	"id-token: write doit être accordé par job, jamais au niveau du workflow" in github.deny with input as workflow
}

test_write_all_is_denied if {
	workflow := object.union(safe, {"permissions": "write-all"})
	"permissions: write-all est interdit" in github.deny with input as workflow
}

test_script_injection_is_denied if {
	step := {"run": "echo \"${{ github.event.pull_request.title }}\""}
	workflow := json.patch(safe, [{"op": "add", "path": "/jobs/checks/steps/-", "value": step}])
	"Job checks : donnée non fiable interpolée dans run, passer par env" in github.deny with input as workflow
}

test_timeout_is_required if {
	workflow := json.patch(safe, [{"op": "remove", "path": "/jobs/checks/timeout-minutes"}])
	"Job checks : timeout-minutes est obligatoire" in github.deny with input as workflow
}
