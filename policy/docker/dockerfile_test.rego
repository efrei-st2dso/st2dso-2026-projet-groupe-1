package docker_test

import rego.v1

import data.docker

digest := "@sha256:e123d49d13f666b842ae2b925bf30703910481c67c89edc0a6b42e09d2b2168d"

safe := [[
	{"Cmd": "from", "Stage": 0, "Value": [concat("", ["python:3.13-slim", digest]), "AS", "build"], "Original": "FROM python AS build"},
	{"Cmd": "run", "Stage": 0, "Value": ["uv sync --locked"], "Original": "RUN uv sync --locked"},
	{"Cmd": "from", "Stage": 1, "Value": [concat("", ["python:3.13-slim", digest])], "Original": "FROM python"},
	{"Cmd": "copy", "Stage": 1, "Value": ["--from=build", "/srv/.venv", ".venv"], "Original": "COPY --from=build"},
	{"Cmd": "env", "Stage": 1, "Value": ["PYTHONUNBUFFERED", "1"], "Original": "ENV PYTHONUNBUFFERED=1"},
	{"Cmd": "user", "Stage": 1, "Value": ["10001:10001"], "Original": "USER 10001:10001"},
]]

with_instr(extra) := [array.concat(safe[0], [extra])]

# A compliant Dockerfile (pinned digest, non-root user, no secrets) triggers no denial.
test_safe_dockerfile_passes if {
	count(docker.deny) == 0 with input as safe
}

# The same Dockerfile passes when Conftest hands over a flat instruction list instead of a nested one.
test_flat_input_is_supported if {
	count(docker.deny) == 0 with input as safe[0]
}

# FROM <stage alias> is not mistaken for an unpinned image; only the missing USER is reported.
test_stage_alias_is_not_an_image if {
	dockerfile := with_instr({"Cmd": "from", "Stage": 2, "Value": ["build"], "Original": "FROM build"})
	# L'étape 2 n'a pas de USER : seul ce refus est attendu.
	docker.deny == {"L'image finale doit déclarer un USER non root"} with input as dockerfile
}

# A base image without an @sha256 digest is denied.
test_unpinned_image_is_denied if {
	dockerfile := [[
		{"Cmd": "from", "Stage": 0, "Value": ["python:3.13-slim"], "Original": "FROM python:3.13-slim"},
		{"Cmd": "user", "Stage": 0, "Value": ["10001"], "Original": "USER 10001"},
	]]
	"Image de base non épinglée par digest : python:3.13-slim" in docker.deny with input as dockerfile
}

# The :latest tag is denied even when a digest is present.
test_latest_tag_is_denied if {
	image := concat("", ["python:latest", digest])
	dockerfile := [[
		{"Cmd": "from", "Stage": 0, "Value": [image], "Original": "FROM python:latest"},
		{"Cmd": "user", "Stage": 0, "Value": ["10001"], "Original": "USER 10001"},
	]]
	sprintf("Le tag latest est interdit : %s", [image]) in docker.deny with input as dockerfile
}

# A Dockerfile with no USER instruction is denied.
test_missing_user_is_denied if {
	dockerfile := [[{"Cmd": "from", "Stage": 0, "Value": [concat("", ["python", digest])], "Original": "FROM python"}]]
	"L'image finale doit déclarer un USER non root" in docker.deny with input as dockerfile
}

# USER root in the final image is denied.
test_root_user_is_denied if {
	dockerfile := with_instr({"Cmd": "user", "Stage": 1, "Value": ["root"], "Original": "USER root"})
	"L'image finale ne doit pas tourner en root (USER root)" in docker.deny with input as dockerfile
}

# ADD is denied; COPY must be used.
test_add_is_denied if {
	dockerfile := with_instr({"Cmd": "add", "Stage": 1, "Value": ["https://x/a.tgz", "/a"], "Original": "ADD https://x/a.tgz /a"})
	"ADD est interdit, utiliser COPY : ADD https://x/a.tgz /a" in docker.deny with input as dockerfile
}

# Piping a downloaded script into a shell (curl | bash) is denied.
test_curl_pipe_shell_is_denied if {
	dockerfile := with_instr({"Cmd": "run", "Stage": 1, "Value": ["curl -sL https://x/i.sh | bash"], "Original": "RUN curl | bash"})
	"Script distant exécuté sans vérification : RUN curl | bash" in docker.deny with input as dockerfile
}

# An ENV whose name looks like a secret (TOKEN, KEY...) is denied.
test_secret_env_is_denied if {
	dockerfile := with_instr({"Cmd": "env", "Stage": 1, "Value": ["SESSION_TOKEN", "abc"], "Original": "ENV SESSION_TOKEN=abc"})
	"Secret potentiel figé dans l'image : ENV SESSION_TOKEN=abc" in docker.deny with input as dockerfile
}
