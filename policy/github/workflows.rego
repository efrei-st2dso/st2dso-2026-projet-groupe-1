# Garde-fous des workflows GitHub Actions (conftest --namespace github).
package github

import rego.v1

jobs := object.get(input, "jobs", {})

# Le YAML 1.1 peut convertir la clé « on » en booléen : on lit les deux formes.
triggers := object.get(input, "on", object.get(input, "true", {}))

triggered_by(event) if triggers == event

triggered_by(event) if {
	is_array(triggers)
	event in triggers
}

triggered_by(event) if {
	is_object(triggers)
	event in object.keys(triggers)
}

steps contains [job_id, step] if {
	some job_id, job in jobs
	some step in object.get(job, "steps", [])
}

deny contains "Le workflow doit déclarer des permissions minimales au niveau racine" if {
	not "permissions" in object.keys(input)
}

deny contains "pull_request_target exécute du code non fiable avec les secrets : interdit" if {
	triggered_by("pull_request_target")
}

deny contains "permissions: write-all est interdit" if {
	input.permissions == "write-all"
}

deny contains msg if {
	some job_id, job in jobs
	job.permissions == "write-all"
	msg := sprintf("Job %s : permissions: write-all est interdit", [job_id])
}

# Toute action tierce doit être épinglée par SHA complet (immuable).
pinned(ref) if startswith(ref, "./")

pinned(ref) if regex.match(`^docker://.+@sha256:[0-9a-f]{64}$`, ref)

pinned(ref) if regex.match(`^[^@]+@[0-9a-f]{40}$`, ref)

deny contains msg if {
	some [job_id, step] in steps
	ref := step.uses
	not pinned(ref)
	msg := sprintf("Job %s : action non épinglée par SHA complet (%s)", [job_id, ref])
}

deny contains msg if {
	some job_id, job in jobs
	ref := job.uses
	not pinned(ref)
	msg := sprintf("Job %s : workflow réutilisable non épinglé par SHA complet (%s)", [job_id, ref])
}

deny contains msg if {
	some [job_id, step] in steps
	startswith(step.uses, "actions/checkout@")
	object.get(object.get(step, "with", {}), "persist-credentials", true) != false
	msg := sprintf("Job %s : actions/checkout doit fixer persist-credentials: false", [job_id])
}

# Un jeton OIDC AWS n'est émis que derrière un environnement protégé.
deny contains msg if {
	some job_id, job in jobs
	object.get(object.get(job, "permissions", {}), "id-token", "none") == "write"
	not job.environment
	msg := sprintf("Job %s : id-token: write exige un environment protégé", [job_id])
}

deny contains msg if {
	object.get(object.get(input, "permissions", {}), "id-token", "none") == "write"
	msg := "id-token: write doit être accordé par job, jamais au niveau du workflow"
}

# Injection de script : les données contrôlées par l'auteur d'une PR ne vont jamais dans run.
untrusted := `\$\{\{\s*(github\.event\.(issue|pull_request|comment|review|review_comment|head_commit|commits|pages|discussion)|github\.head_ref)`

deny contains msg if {
	some [job_id, step] in steps
	regex.match(untrusted, step.run)
	msg := sprintf("Job %s : donnée non fiable interpolée dans run, passer par env", [job_id])
}

deny contains msg if {
	some job_id, job in jobs
	not job.uses
	not job["timeout-minutes"]
	msg := sprintf("Job %s : timeout-minutes est obligatoire", [job_id])
}
