# Garde-fous du Dockerfile Portelune (conftest --namespace docker).
package docker

import rego.v1

# Le parseur Dockerfile de conftest renvoie une liste d'instructions,
# éventuellement enveloppée dans une liste par fichier : on accepte les deux formes.
instructions contains instr if {
	some instr in input
	is_object(instr)
}

instructions contains instr if {
	some stage in input
	is_array(stage)
	some instr in stage
}

froms contains instr if {
	some instr in instructions
	lower(instr.Cmd) == "from"
}

# Noms d'étapes déclarés par « FROM image AS nom ».
stage_aliases contains lower(instr.Value[2]) if {
	some instr in froms
	count(instr.Value) >= 3
	lower(instr.Value[1]) == "as"
}

final_stage := max({instr.Stage | some instr in instructions})

external_image(instr) if {
	image := lower(instr.Value[0])
	image != "scratch"
	not image in stage_aliases
}

deny contains msg if {
	some instr in froms
	external_image(instr)
	not contains(instr.Value[0], "@sha256:")
	msg := sprintf("Image de base non épinglée par digest : %s", [instr.Value[0]])
}

deny contains msg if {
	some instr in froms
	external_image(instr)
	regex.match(`:latest(@|$)`, instr.Value[0])
	msg := sprintf("Le tag latest est interdit : %s", [instr.Value[0]])
}

root_users := {"root", "0", "0:0", "root:root"}

final_users contains lower(instr.Value[0]) if {
	some instr in instructions
	lower(instr.Cmd) == "user"
	instr.Stage == final_stage
}

deny contains "L'image finale doit déclarer un USER non root" if {
	count(final_users) == 0
}

deny contains msg if {
	some user in final_users
	user in root_users
	msg := sprintf("L'image finale ne doit pas tourner en root (USER %s)", [user])
}

deny contains msg if {
	some instr in instructions
	lower(instr.Cmd) == "add"
	msg := sprintf("ADD est interdit, utiliser COPY : %s", [instr.Original])
}

deny contains msg if {
	some instr in instructions
	lower(instr.Cmd) == "run"
	some fragment in instr.Value
	regex.match(`(curl|wget)[^|]*\|\s*(ba|z)?sh`, fragment)
	msg := sprintf("Script distant exécuté sans vérification : %s", [instr.Original])
}

deny contains msg if {
	some instr in instructions
	lower(instr.Cmd) == "run"
	some fragment in instr.Value
	regex.match(`(^|[\s;&|])sudo\s`, fragment)
	msg := sprintf("sudo est interdit dans l'image : %s", [instr.Original])
}

sensitive_name := `(?i)(secret|passw(or)?d|token|api_?key|access_?key|private_?key)`

deny contains msg if {
	some instr in instructions
	lower(instr.Cmd) in {"env", "arg"}
	some fragment in instr.Value
	regex.match(sensitive_name, fragment)
	msg := sprintf("Secret potentiel figé dans l'image : %s", [instr.Original])
}
