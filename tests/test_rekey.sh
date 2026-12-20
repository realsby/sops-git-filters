#!/usr/bin/env bash
# rekey.sh
# shellcheck disable=SC2154  # OUT/RC/TOOL/AGE_* come from tests/lib.sh

decrypt_as_b() { # stdin: a json-format blob; decrypt with key B only
	SOPS_AGE_KEY_FILE="${AGE_KEY_B}" sops decrypt --input-type json --output-type binary
}

test_rekey_adds_a_recipient() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	write_sops_yaml "${AGE_PUB_B}"
	git add .sops.yaml
	git commit -q -m "add recipient B"

	# Touching and re-adding changes nothing: the plaintext is the same,
	# so the clean filter reuses the stored blob.
	touch .env
	git add .env
	assert_not_contains "$(stored .env)" "${AGE_PUB_B}" "blob after touch + add"

	run "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "rekey.sh exit status"
	assert_contains "${OUT}" "re-keyed  .env"$'\n'"          added:   $(shown_key "${AGE_PUB_B}")"$'\n' "rekey.sh names the file and the key it added"
	assert_not_contains "${OUT}" "removed:" "rekey.sh output"
	assert_contains "$(stored .env)" "${AGE_PUB_B}" "recipient B in the staged blob"
	assert_eq "$(stored .env | decrypt_as_b)" "A=1" "key B decrypts the staged blob"
	assert_eq "$(cat .env)" "A=1" "working copy is untouched"
	assert_eq "$(git status --porcelain)" "M  .env" "staged, nothing else"

	git commit -q -m "re-key for B"
	local id
	id="$(blob_id .env)"
	run "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "second run"
	assert_contains "${OUT}" "0 file(s) re-keyed" "second run output"
	assert_eq "$(blob_id .env)" "${id}" "blob after a second run"
}

test_rekey_removes_a_recipient() {
	new_repo repo
	write_sops_yaml "${AGE_PUB_B}"
	git add .sops.yaml
	git commit -q -m "recipients A and B"
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	assert_eq "$(stored .env | decrypt_as_b)" "A=1" "key B decrypts before"

	# shellcheck disable=SC2119  # back to key A only
	write_sops_yaml
	git add .sops.yaml
	git commit -q -m "remove recipient B"
	run "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "rekey.sh exit status"
	assert_contains "${OUT}" "re-keyed  .env"$'\n'"          removed: $(shown_key "${AGE_PUB_B}")"$'\n' "rekey.sh names the file and the key it removed"
	assert_not_contains "$(stored .env)" "${AGE_PUB_B}" "recipient B in the staged blob"
	run decrypt_as_b <<<"$(stored .env)"
	assert_ne "${RC}" "0" "key B must not decrypt the re-keyed blob"
	assert_eq "$(plain_of_stored .env)" "A=1" "key A still decrypts"
}

test_rekey_dotenv_nested_file() {
	new_repo repo dotenv
	mkdir -p stacks/app
	printf 'A=1\n' >stacks/app/.env
	git add stacks/app/.env
	git commit -q -m "add a nested .env"
	write_sops_yaml "${AGE_PUB_B}"

	run "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "rekey.sh exit status"
	assert_contains "$(stored stacks/app/.env)" "${AGE_PUB_B}" "recipient B in the staged blob"
	assert_eq "$(plain_of_stored stacks/app/.env dotenv)" "A=1" "plaintext"
	run "${TOOL}/encryption-guard.sh"
	assert_eq "${RC}" "0" "guard after the re-key"
}

# sops picks the creation rule by the file's path relative to .sops.yaml.
# The copies rekey.sh works on must sit at the same relative paths.
test_rekey_follows_path_rules() {
	new_repo repo
	mkdir -p team
	printf 'X=1\n' >team/shared.secret
	printf 'Y=1\n' >private.secret
	git add team/shared.secret private.secret
	git commit -q -m "two secrets, key A only"

	# [/\\], not /: on Windows sops matches the path with backslashes.
	cat >.sops.yaml <<YAML
creation_rules:
  - path_regex: ^team[/\\\\]
    key_groups:
      - age:
          - ${AGE_PUB_A}
          - ${AGE_PUB_B}
  - path_regex: .*
    key_groups:
      - age:
          - ${AGE_PUB_A}
YAML
	run "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "rekey.sh exit status"
	assert_contains "$(stored team/shared.secret)" "${AGE_PUB_B}" "team/ file gets recipient B"
	assert_not_contains "$(stored private.secret)" "${AGE_PUB_B}" "the other file does not"
}

test_rekey_dry_run_and_path_limit() {
	new_repo repo
	printf 'A=1\n' >.env
	printf 'B=1\n' >other.secret
	git add .env other.secret
	git commit -q -m "two secrets"
	write_sops_yaml "${AGE_PUB_B}"
	local env_id other_id
	env_id="$(blob_id .env)"
	other_id="$(blob_id other.secret)"

	run "${TOOL}/rekey.sh" --dry-run
	assert_eq "${RC}" "0" "dry run exit status"
	assert_contains "${OUT}" "would re-key  .env"$'\n'"          added:   $(shown_key "${AGE_PUB_B}")"$'\n' "dry run output"
	assert_eq "$(blob_id .env)" "${env_id}" "dry run stages nothing"

	run "${TOOL}/rekey.sh" other.secret
	assert_eq "${RC}" "0" "limited run exit status"
	assert_ne "$(blob_id other.secret)" "${other_id}" "the named file is re-keyed"
	assert_eq "$(blob_id .env)" "${env_id}" "the other file is left alone"
}

test_rekey_reports_a_plaintext_blob() {
	git_init repo
	cd repo || exit 1
	printf 'P=legacy\n' >.env
	git add .env
	git commit -q -m "plaintext secret, before the filter"
	vendor_tool
	write_sops_yaml
	printf '.env filter=sops diff=sops\n' >.gitattributes
	git add -A
	git commit -q -m "adopt sops-git-filters"

	run "${TOOL}/rekey.sh"
	assert_eq "${RC}" "1" "rekey.sh exit status"
	assert_contains "${OUT}" "FAILED  .env" "rekey.sh output"
	assert_eq "$(stored .env)" "P=legacy" "the blob is left alone"
}

test_rekey_without_keys_fails_and_stages_nothing() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	write_sops_yaml "${AGE_PUB_B}"
	local id
	id="$(blob_id .env)"

	run env SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/rekey.sh"
	assert_eq "${RC}" "1" "rekey.sh exit status"
	assert_eq "$(blob_id .env)" "${id}" "nothing staged"
	assert_eq "$(ls -d .git/sops-rekey.* 2>/dev/null || true)" "" "work directory removed"
}

# git could not write the index (another git process holds the lock, or
# the lock file of a crashed one is still there). Then nothing was
# re-keyed, and rekey.sh must say so and fail.
test_rekey_fails_when_the_index_cannot_be_written() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	write_sops_yaml "${AGE_PUB_B}"
	git add .sops.yaml
	git commit -q -m "add recipient B"
	local before
	before="$(blob_id .env)"

	: >.git/index.lock
	run "${TOOL}/rekey.sh"
	rm -f .git/index.lock
	assert_ne "${RC}" "0" "rekey.sh exit status while the index is locked"
	assert_contains "${OUT}" "FAILED  .env" "rekey.sh output"
	assert_not_contains "${OUT}" "re-keyed  .env" "rekey.sh output"
	assert_contains "${OUT}" "0 file(s) re-keyed and staged, 0 already match .sops.yaml, 1 failed" "rekey.sh summary"
	assert_eq "$(blob_id .env)" "${before}" "index entry after the failed run"

	run "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "rekey.sh exit status without the lock"
	assert_contains "${OUT}" "re-keyed  .env" "rekey.sh output"
	assert_contains "$(stored .env)" "${AGE_PUB_B}" "recipient B in the staged blob"
}

# rekey.sh while the working copy still holds the old ciphertext (install.sh
# ran without the key). That copy is a SOPS document, but no longer the
# version git holds: git status must not take it for an edit that undoes
# the re-key. It decrypts to the same plaintext, so the re-keyed blob
# stays (audit A-13).
test_rekey_with_the_old_ciphertext_in_the_working_copy() {
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	cd ..
	fresh_clone origin clone
	run env SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/install.sh"
	assert_contains "$(cat .env)" 'ENC[AES256_GCM' "working copy still holds ciphertext"

	write_sops_yaml "${AGE_PUB_B}"
	run "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "rekey.sh exit status"
	assert_eq "$(git status --porcelain -- .env)" "M  .env" "git status of .env"
	git add -A
	assert_contains "$(stored .env)" "${AGE_PUB_B}" "recipient B in the staged blob after git add -A"
	assert_eq "$(stored .env | decrypt_as_b)" "A=1" "key B decrypts the staged blob"
}

# rekey.sh changes the index, and the commit that follows carries the
# .gitattributes of the index: which files are SOPS-managed is read from
# there, as the guard reads it, not from an unstaged edit (audit A-11).
test_rekey_reads_the_attributes_of_the_index() {
	new_repo repo
	printf 'A=1\n' >.env
	printf 'not a secret\n' >notes.txt
	git add .env notes.txt
	git commit -q -m "add .env and notes.txt"
	write_sops_yaml "${AGE_PUB_B}"
	git add .sops.yaml
	git commit -q -m "add recipient B"

	# Unstaged: .env loses filter=sops, notes.txt (plaintext in git) gets it.
	printf '.env -filter\n*.txt filter=sops diff=sops\n' >>.gitattributes
	run "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "rekey.sh exit status"
	assert_contains "${OUT}" "re-keyed  .env" "rekey.sh output"
	# (git may still run the clean filter on notes.txt to compare it, as
	# the working tree's attributes say; that stages nothing.)
	assert_not_contains "${OUT}" "FAILED  notes.txt" "a file the index does not mark is left alone"
	assert_not_contains "${OUT}" "re-keyed  notes.txt" "a file the index does not mark is left alone"
	assert_contains "$(stored .env)" "${AGE_PUB_B}" "recipient B in the staged blob"
	assert_eq "$(stored notes.txt)" "not a secret" "notes.txt in the index"
}

# sops_blob_for_a <text> : a SOPS document (json) of <text> for key A
# only, written to the object store; prints its object id
sops_blob_for_a() {
	printf '%s\n' "$1" |
		sops encrypt --age "${AGE_PUB_A}" --input-type binary --output-type json --filename-override any.secret |
		git hash-object -w --stdin
}

# --check needs no key and changes nothing. sops updatekeys, without
# --yes, compares the keys each blob names with those of its creation
# rule and stops before it asks for the data key (audit SEC-003).
test_rekey_check_needs_no_key() {
	new_repo repo
	printf 'A=1\n' >.env
	printf 'B=1\n' >b.secret
	git add .env b.secret
	git commit -q -m "two secrets for key A"
	local index_before
	index_before="$(git ls-files -s)"

	run env SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/rekey.sh" --check
	assert_eq "${RC}" "0" "rekey.sh --check exit status, the keys are equal"
	assert_contains "${OUT}" "Check: 2 file(s) match .sops.yaml, 0 name other keys, 0 could not be checked." "rekey.sh --check summary"

	# .sops.yaml names one key more than the blobs.
	write_sops_yaml "${AGE_PUB_B}"
	run env SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/rekey.sh" --check
	assert_eq "${RC}" "1" "rekey.sh --check exit status, a key more in .sops.yaml"
	assert_contains "${OUT}" "differs  .env"$'\n'"          added:   $(shown_key "${AGE_PUB_B}")"$'\n' "the file and the key"
	assert_contains "${OUT}" "differs  b.secret"$'\n'"          added:   $(shown_key "${AGE_PUB_B}")"$'\n' "the file and the key"
	assert_contains "${OUT}" "Check: 0 file(s) match .sops.yaml, 2 name other keys, 0 could not be checked." "rekey.sh --check summary"
	assert_eq "$(git ls-files -s)" "${index_before}" "the index"
	assert_eq "$(git status --porcelain)" " M .sops.yaml" "git status"
	assert_eq "$(cat .env)" "A=1" "the working copy"
	assert_eq "$(ls -d .git/sops-rekey.* 2>/dev/null || true)" "" "work directory removed"

	# A blob names one key more than .sops.yaml.
	run "${TOOL}/rekey.sh" .env
	assert_eq "${RC}" "0" "rekey.sh .env exit status"
	git commit -q -m "re-key .env for keys A and B"
	# shellcheck disable=SC2119  # back to key A only
	write_sops_yaml
	index_before="$(git ls-files -s)"
	run env SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/rekey.sh" --check
	assert_eq "${RC}" "1" "rekey.sh --check exit status, a key more in the blob"
	assert_contains "${OUT}" "differs  .env"$'\n'"          removed: $(shown_key "${AGE_PUB_B}")"$'\n' "the file and the key"
	assert_not_contains "${OUT}" "differs  b.secret" "rekey.sh --check output"
	assert_contains "${OUT}" "Check: 1 file(s) match .sops.yaml, 1 name other keys, 0 could not be checked." "rekey.sh --check summary"
	assert_eq "$(git ls-files -s)" "${index_before}" "the index"
}

# --check never lets sops go ahead: it never passes --yes, and sops reads
# nothing of what the caller types. Here the key is at hand and "y" is on
# stdin, so a sops that got either would re-key. The stand-in fails the
# run when it sees --yes, and writes down what it could read.
test_rekey_check_never_passes_yes() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	write_sops_yaml "${AGE_PUB_B}"
	local index_before
	index_before="$(git ls-files -s)"
	stub ../fakebin sops <<'STUB'
case " $* " in
*" updatekeys "*)
	printf 'updatekeys' >>"${SGF_STUB_LOG}"
	for arg in "$@"; do
		case "${arg}" in
		--yes | -y | --yes=* | -y=*)
			printf ' %s\n' "${arg}" >>"${SGF_STUB_LOG}"
			echo "stand-in sops: rekey.sh --check passed ${arg}" >&2
			exit 99
			;;
		esac
	done
	if IFS= read -r line; then
		printf ' stdin=%s' "${line}" >>"${SGF_STUB_LOG}"
	fi
	printf '\n' >>"${SGF_STUB_LOG}"
	;;
esac
exec "${REAL}" "$@"
STUB
	run env SGF_STUB_LOG="${PWD}/../sops.log" PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/rekey.sh" --check <<<$'y\ny\ny'
	assert_eq "${RC}" "1" "rekey.sh --check exit status"
	assert_eq "$(cat ../sops.log)" "updatekeys" "what the stand-in saw"
	assert_contains "${OUT}" "differs  .env"$'\n'"          added:   $(shown_key "${AGE_PUB_B}")"$'\n' "rekey.sh --check output"
	assert_eq "$(git ls-files -s)" "${index_before}" "the index"
}

# The same in the dotenv format, whose metadata are sops_ lines.
test_rekey_check_dotenv() {
	new_repo repo dotenv
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	run env SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/rekey.sh" --check
	assert_eq "${RC}" "0" "rekey.sh --check exit status, the keys are equal"
	write_sops_yaml "${AGE_PUB_B}"
	run env SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/rekey.sh" --check
	assert_eq "${RC}" "1" "rekey.sh --check exit status, a key more in .sops.yaml"
	assert_contains "${OUT}" "differs  .env"$'\n'"          added:   $(shown_key "${AGE_PUB_B}")"$'\n' "the file and the key"
}

# A sops that re-keys without asking (exit 0, no list of changes, the
# copy rewritten) must not pass for a match: a changed copy is a
# difference.
test_rekey_check_takes_a_changed_copy_for_a_difference() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	local index_before
	index_before="$(git ls-files -s)"
	stub ../fakebin sops <<'STUB'
case " $* " in
*" updatekeys "*)
	for file in "$@"; do :; done
	printf ' ' >>"${file}"
	exit 0
	;;
esac
exec "${REAL}" "$@"
STUB
	run env PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/rekey.sh" --check
	assert_eq "${RC}" "1" "rekey.sh --check exit status"
	assert_contains "${OUT}" "differs  .env: sops updatekeys changed the copy without asking" "rekey.sh --check output"
	assert_eq "$(git ls-files -s)" "${index_before}" "the index"
}

# A file that sops cannot check (here: no creation rule matches it) fails
# the check; the others are still checked.
test_rekey_check_fails_for_a_file_it_cannot_check() {
	new_repo repo
	printf 'A=1\n' >.env
	printf 'B=1\n' >b.secret
	git add .env b.secret
	git commit -q -m "two secrets"
	cat >.sops.yaml <<YAML
creation_rules:
  - path_regex: ^\.env\$
    key_groups:
      - age:
          - ${AGE_PUB_A}
YAML
	run env SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/rekey.sh" --check
	assert_eq "${RC}" "1" "rekey.sh --check exit status"
	assert_contains "${OUT}" "FAILED  b.secret: sops updatekeys could not check it" "rekey.sh --check output"
	assert_contains "${OUT}" "no matching creation rules" "what sops said"
	assert_contains "${OUT}" "Check: 1 file(s) match .sops.yaml, 0 name other keys, 1 could not be checked." "rekey.sh --check summary"
}

# Other kinds of key are compared from the names in the metadata, with
# no credentials and no key service: a hand-written AWS KMS and Vault
# entry next to the age key. vault.example.invalid has no address.
test_rekey_check_compares_other_kinds_of_key() {
	new_repo repo
	local kms vault oid
	kms='"kms": [{"arn": "arn:aws:kms:eu-central-1:111111111111:key/k1", "created_at": "2026-01-01T00:00:00Z", "enc": "AQICAH==", "aws_profile": ""}]'
	vault='"hc_vault": [{"vault_address": "https://vault.example.invalid:8200", "engine_path": "transit", "key_name": "k", "created_at": "2026-01-01T00:00:00Z", "enc": "e"}]'
	oid="$(git cat-file blob "$(sops_blob_for_a 'A=1')" | swap '"age": [' "${kms}, ${vault}, \"age\": [" | git hash-object -w --stdin)"
	git update-index --add --cacheinfo "100644,${oid},deploy.secret"
	git commit -q -m "a secret for age, AWS KMS and Vault"

	cat >.sops.yaml <<YAML
creation_rules:
  - path_regex: .*
    age: ${AGE_PUB_A}
    kms: arn:aws:kms:eu-central-1:111111111111:key/k1
    hc_vault_transit_uri: https://vault.example.invalid:8200/v1/transit/keys/k
YAML
	run env SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/rekey.sh" --check
	assert_eq "${RC}" "0" "rekey.sh --check exit status, the keys are equal"

	cat >.sops.yaml <<YAML
creation_rules:
  - path_regex: .*
    age: ${AGE_PUB_A}
    kms: arn:aws:kms:eu-central-1:111111111111:key/k2
YAML
	run env SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/rekey.sh" --check
	assert_eq "${RC}" "1" "rekey.sh --check exit status, other keys"
	assert_contains "${OUT}" "differs  deploy.secret" "rekey.sh --check output"
	assert_contains "${OUT}" "          added:   arn:aws:kms:eu-central-1:111111111111:key/k2"$'\n' "the KMS key added"
	assert_contains "${OUT}" "          removed: arn:aws:kms:eu-central-1:111111111111:key/k1"$'\n' "the KMS key removed"
	assert_contains "${OUT}" "          removed: https://vault.example.invalid:8200/v1/transit/keys/k"$'\n' "the Vault key removed"
}

# ── A fake Vault on 127.0.0.1 ────
# fake_vault.py <log> <port file> : listens on a free port of 127.0.0.1,
# writes the port to <port file>, and for every connection appends
# "connection" and the first line of the request to <log>. It answers
# 400, which the Vault client of sops does not retry. It stops when
# <port file> is gone, and after five minutes in any case.
FAKE_VAULT_PY='import os, socket, sys, time
log, port_file = sys.argv[1], sys.argv[2]
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(("127.0.0.1", 0))
server.listen(16)
server.settimeout(0.2)
with open(port_file + ".tmp", "w") as f:
    f.write(str(server.getsockname()[1]))
os.replace(port_file + ".tmp", port_file)
end = time.time() + 300
while time.time() < end and os.path.exists(port_file):
    try:
        conn, _ = server.accept()
    except socket.timeout:
        continue
    with open(log, "ab") as f:
        f.write(b"connection\n")
    conn.settimeout(2)
    try:
        request = conn.recv(65536)
    except OSError:
        request = b""
    with open(log, "ab") as f:
        f.write(request.split(b"\r\n", 1)[0] + b"\n")
    try:
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"errors\":[\"fake\"]}\n\n")
    except OSError:
        pass
    conn.close()
'

# python_3 : the name of a python 3.3 or newer on PATH, or nothing
python_3() {
	local py
	for py in python3 python; do
		if command -v "${py}" >/dev/null 2>&1 &&
			"${py}" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 3) else 1)' >/dev/null 2>&1; then
			printf '%s\n' "${py}"
			return 0
		fi
	done
	return 1
}

# --check sends nothing to a key service, also with a token at hand. A
# blob names an age key and a Vault on 127.0.0.1, where a fake Vault
# writes down every connection. `sops decrypt` of the same blob without
# the age key does reach it: that shows the fake would see a request.
FAKE_VAULT_PID=""
test_rekey_check_sends_nothing_to_a_key_service() {
	local py port vault oid i
	py="$(python_3)" || skip "no python 3 on PATH to run a fake Vault on 127.0.0.1"
	new_repo repo
	printf '%s' "${FAKE_VAULT_PY}" >../fake_vault.py
	: >../vault.log
	"${py}" ../fake_vault.py ../vault.log ../vault.port </dev/null >../fake_vault.out 2>&1 &
	FAKE_VAULT_PID=$!
	trap 'rm -f ../vault.port; kill "${FAKE_VAULT_PID}" 2>/dev/null || true' EXIT
	for ((i = 0; i < 100; i++)); do
		[[ -s ../vault.port ]] && break
		sleep 0.1
	done
	port="$(cat ../vault.port 2>/dev/null || true)"
	[[ "${port}" =~ ^[0-9]+$ ]] || fail "the fake Vault did not start: $(cat ../fake_vault.out)"

	vault='"hc_vault": [{"vault_address": "http://127.0.0.1:'"${port}"'", "engine_path": "transit", "key_name": "k", "created_at": "2026-01-01T00:00:00Z", "enc": "vault:v1:AAAA"}]'
	oid="$(git cat-file blob "$(sops_blob_for_a 'A=1')" | swap '"age": [' "${vault}, \"age\": [" | git hash-object -w --stdin)"
	git update-index --add --cacheinfo "100644,${oid},deploy.secret"
	git commit -q -m "a secret for age and a Vault on 127.0.0.1"

	cat >.sops.yaml <<YAML
creation_rules:
  - path_regex: .*
    age: ${AGE_PUB_A}
    hc_vault_transit_uri: http://127.0.0.1:${port}/v1/transit/keys/k
YAML
	run env SOPS_AGE_KEY_FILE="${NO_KEY}" VAULT_TOKEN=a-token-for-the-fake-vault "${TOOL}/rekey.sh" --check
	assert_eq "${RC}" "0" "rekey.sh --check exit status, the keys are equal"
	# shellcheck disable=SC2119  # key A only: the Vault key goes
	write_sops_yaml
	run env SOPS_AGE_KEY_FILE="${NO_KEY}" VAULT_TOKEN=a-token-for-the-fake-vault "${TOOL}/rekey.sh" --check
	assert_eq "${RC}" "1" "rekey.sh --check exit status, the Vault key removed"
	assert_contains "${OUT}" "          removed: http://127.0.0.1:${port}/v1/transit/keys/k"$'\n' "the Vault key removed"
	assert_eq "$(cat ../vault.log)" "" "what the fake Vault got during rekey.sh --check"

	git cat-file blob "${oid}" >../blob.json
	run env SOPS_AGE_KEY_FILE="${NO_KEY}" VAULT_TOKEN=a-token-for-the-fake-vault sops decrypt --input-type json --output-type binary ../blob.json
	assert_ne "${RC}" "0" "sops decrypt without the age key"
	assert_contains "$(cat ../vault.log)" "/v1/transit/decrypt/k" "what the fake Vault got from sops decrypt"

	rm -f ../vault.port
	wait "${FAKE_VAULT_PID}" 2>/dev/null || true
}

# With more than one key group, each key is named with its group, and a
# change of the number of groups needed (shamir_threshold) is named too.
test_rekey_check_names_the_key_group() {
	new_repo repo
	cat >two-groups.yaml <<YAML
creation_rules:
  - path_regex: .*
    shamir_threshold: 2
    key_groups:
      - age:
          - ${AGE_PUB_A}
      - age:
          - ${AGE_PUB_B}
YAML
	local oid
	oid="$(printf 'A=1\n' | sops --config two-groups.yaml encrypt --input-type binary --output-type json --filename-override deploy.secret | git hash-object -w --stdin)"
	git update-index --add --cacheinfo "100644,${oid},deploy.secret"
	git commit -q -m "a secret for two key groups"

	run env SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/rekey.sh" --check
	assert_eq "${RC}" "1" "rekey.sh --check exit status"
	assert_contains "${OUT}" "differs  deploy.secret"$'\n'"          removed: $(shown_key "${AGE_PUB_B}") (key group 2)"$'\n'"          shamir_threshold: 1 (was 2)"$'\n' "rekey.sh --check output"
}

# A key name with a newline and then "+++ shamir_threshold: " is a name:
# what follows is not a number, so it is printed as a name, with "?" for
# the ESC, and not as the threshold, raw. Made by hand: a Vault key whose
# name holds the newline and an escape sequence (doubled backslashes:
# swap passes them through awk -v, which reads escapes).
test_rekey_check_shows_a_threshold_in_a_key_name_as_a_name() {
	new_repo repo
	local vault oid
	vault='"hc_vault": [{"vault_address": "https://vault.example.invalid", "engine_path": "transit", "key_name": "k\\n+++ shamir_threshold: \\u001b[2J", "created_at": "2026-01-01T00:00:00Z", "enc": "vault:v1:AAAA"}]'
	oid="$(git cat-file blob "$(sops_blob_for_a 'A=1')" | swap '"age": [' "${vault}, \"age\": [" | git hash-object -w --stdin)"
	git update-index --add --cacheinfo "100644,${oid},deploy.secret"
	git commit -q -m "a secret for age and a Vault key with a newline in its name"

	run env SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/rekey.sh" --check
	assert_eq "${RC}" "1" "rekey.sh --check exit status, the Vault key removed"
	assert_contains "${OUT}" "          removed: https://vault.example.invalid/v1/transit/keys/k"$'\n'"          added:   shamir_threshold: ?[2J"$'\n' "rekey.sh --check output"
	assert_not_contains "${OUT}" $'\033' "rekey.sh --check output"
	assert_not_contains "${OUT}" "          shamir_threshold:" "rekey.sh --check output"
}

# Names that git quotes in its text output, and names that look like
# pathspec magic, an option or an index stage: each one is re-keyed under
# its own name, and named as git prints it when it holds a control
# character. Staged straight into the index.
test_rekey_handles_awkward_names() {
	new_repo repo
	local names=(
		'with space.secret'
		$'tab\there.secret'
		$'new\nline.secret'
		'quote"double.secret'
		"quote'single.secret"
		'back\slash.secret'
		$'ctrl\001char.secret'
		$'cr\rchar.secret'
		$'caf\303\251.secret'
		'glob*star[1]?.secret'
		':colon.secret'
		'-dash.secret'
		'2:stage.secret'
		':(literal)magic.secret'
		'"starts with a quote.secret'
		'sub dir/"quoted" dir/x.secret'
	)
	# rekey.sh writes a copy of each file: the names the file system and
	# git take here (not on Windows: : \ * ? " and control characters);
	# the others are named in a skip at the end.
	names_taken "${names[@]}"
	names=("${TAKEN[@]}")
	local name i=0
	for name in "${names[@]}"; do
		i=$((i + 1))
		git update-index --add --cacheinfo "100644,$(sops_blob_for_a "PW=${i}"),${name}"
	done
	git commit -q -m "awkward names"
	write_sops_yaml "${AGE_PUB_B}"

	run "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "rekey.sh exit status"
	assert_contains "${OUT}" "${#names[@]} file(s) re-keyed and staged, 0 already match .sops.yaml, 0 failed" "rekey.sh summary"
	i=0
	for name in "${names[@]}"; do
		i=$((i + 1))
		assert_contains "${OUT}" "re-keyed  $(shown_name "${name}")"$'\n' "rekey.sh names [${name}]"
		assert_eq "$(git cat-file blob ":0:${name}" | decrypt_as_b)" "PW=${i}" "key B decrypts the staged blob of [${name}]"
	done
	skip_if_refused
}

# A path in a conflict is not re-keyed: each of its stages is reported,
# and the other files are re-keyed all the same.
test_rekey_reports_unmerged_entries() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	local stage
	for stage in 1 2 3; do
		printf '100644 %s %s\tc.secret\n' "$(sops_blob_for_a "stage ${stage}")" "${stage}" | git update-index --index-info
	done
	write_sops_yaml "${AGE_PUB_B}"

	run "${TOOL}/rekey.sh"
	assert_eq "${RC}" "1" "rekey.sh exit status"
	assert_eq "$(printf '%s\n' "${OUT}" | grep -c '^FAILED  c.secret: unmerged')" "3" "one line per stage"
	assert_contains "${OUT}" "re-keyed  .env" "the other file is re-keyed"
	assert_contains "${OUT}" "1 file(s) re-keyed and staged, 0 already match .sops.yaml, 3 failed" "rekey.sh summary"
}

# Paths on the command line are taken from where rekey.sh is started.
test_rekey_path_limit_from_a_subdirectory() {
	new_repo repo
	mkdir -p team
	printf 'A=1\n' >team/a.secret
	printf 'B=1\n' >team/b.secret
	printf 'C=1\n' >c.secret
	git add team c.secret
	git commit -q -m "three secrets"
	write_sops_yaml "${AGE_PUB_B}"
	local b_id c_id
	b_id="$(blob_id team/b.secret)"
	c_id="$(blob_id c.secret)"

	run sh -c "cd team && '${PWD}/${TOOL}/rekey.sh' a.secret"
	assert_eq "${RC}" "0" "rekey.sh exit status"
	assert_contains "${OUT}" "re-keyed  team/a.secret" "rekey.sh output"
	assert_eq "$(stored team/a.secret | decrypt_as_b)" "A=1" "key B decrypts the named file"
	assert_eq "$(blob_id team/b.secret)" "${b_id}" "the other file in the directory"
	assert_eq "$(blob_id c.secret)" "${c_id}" "the file outside the directory"

	run sh -c "cd team && '${PWD}/${TOOL}/rekey.sh' --dry-run nothing-here.secret"
	assert_eq "${RC}" "0" "rekey.sh exit status for a path that matches nothing"
	assert_contains "${OUT}" "No tracked files match." "rekey.sh output for a path that matches nothing"
	run "${TOOL}/rekey.sh" --dry-run notes.txt .gitattributes
	assert_contains "${OUT}" "0 file(s) would be re-keyed, 0 already match .sops.yaml, 0 failed." "rekey.sh output for files that are not SOPS-managed"
}

# An answer of git check-attr that does not fit the listing (cut short,
# or in another order) says nothing about which files are SOPS-managed:
# rekey.sh fails and stages nothing.
test_rekey_stages_nothing_when_check_attr_answers_wrong() {
	new_repo repo
	printf 'A=1\n' >.env
	printf 'TOKEN=abc\n' >b.secret
	git add .env b.secret
	git commit -q -m "two secrets"
	write_sops_yaml "${AGE_PUB_B}"
	local index_before mode
	index_before="$(git ls-files -s)"
	stub ../fakebin git <<'STUB'
case " $* " in
*" check-attr "*)
	case "${SGF_STUB_MODE}" in
	short) "${REAL}" "$@" </dev/null ;;
	reversed) sort -r | "${REAL}" "$@" ;;
	esac
	exit $?
	;;
esac
exec "${REAL}" "$@"
STUB
	for mode in short reversed; do
		run env SGF_STUB_MODE="${mode}" PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/rekey.sh"
		assert_eq "${RC}" "1" "rekey.sh exit status (${mode})"
		assert_contains "${OUT}" "Nothing was re-keyed" "rekey.sh message (${mode})"
		assert_not_contains "${OUT}" "re-keyed  " "rekey.sh output (${mode})"
		assert_eq "$(git ls-files -s)" "${index_before}" "the index (${mode})"
	done
}

# rekey.sh walked every tracked path in bash, twice, the slow pattern the
# guard lost in audit A-01: 19 seconds with 60,000 tracked files, 50 with
# the 100,000 here. It now lists the SOPS-managed entries as the guard
# does, and its time follows their number: 0.6 seconds here on a laptop,
# for both runs. The limit leaves a slow CI runner six times that.
test_rekey_is_fast_with_many_tracked_files() {
	new_repo repo
	printf 'A=1\n' >.env
	printf 'TOKEN=abc\n' >deploy.secret
	git add .env deploy.secret
	git commit -q -m "two secrets"
	write_sops_yaml "${AGE_PUB_B}"
	local before
	before="$(git ls-files | wc -l)"
	add_index_entries 100000
	assert_eq "$(git ls-files | wc -l | tr -d " ")" "$((before + 100000))" "test fixture: tracked files"

	timed "${TOOL}/rekey.sh" --dry-run
	assert_eq "${RC}" "0" "rekey.sh --dry-run exit status"
	faster_than "${SECS}" 4 || fail "rekey.sh --dry-run took ${SECS} s for 100,000 tracked files"
	timed "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "rekey.sh exit status"
	faster_than "${SECS}" 4 || fail "rekey.sh took ${SECS} s for 100,000 tracked files"
	assert_eq "$(stored .env | decrypt_as_b)" "A=1" "key B decrypts .env"
	assert_eq "$(stored deploy.secret | decrypt_as_b)" "TOKEN=abc" "key B decrypts deploy.secret"
}

# rekey.sh records its process id, as the merge driver does. Killed with
# kill -9 it cannot remove its directory; the next checkout does, since
# that process is gone (audit SEC-009).
test_rekey_killed_run_is_removed_by_the_next_checkout() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	write_sops_yaml "${AGE_PUB_B}"
	# A stand-in for sops that kills rekey.sh while it re-keys, by the
	# process id in the work directory: one up from the tree that holds
	# the .sops.yaml it is given.
	stub ../fakebin sops <<'STUB'
case " $* " in
*" updatekeys "*)
	config=""
	previous=""
	for arg in "$@"; do
		[[ "${previous}" != "--config" ]] || config="${arg}"
		previous="${arg}"
	done
	read -r pid _ <"$(dirname "$(dirname "${config}")")/pid"
	printf '%s\n' "${pid}" >"${FAKE_SOPS_SEEN}"
	kill -9 "${pid}"
	exit 1
	;;
esac
exec "${REAL}" "$@"
STUB
	run env PATH="${PWD}/../fakebin:${PATH}" FAKE_SOPS_SEEN="${PWD}/../seen" "${TOOL}/rekey.sh"
	assert_ne "${RC}" "0" "rekey.sh exit status when it is killed"
	case "$(cat ../seen)" in
	"" | *[!0-9]*) fail "rekey.sh recorded no process id: [$(cat ../seen)]" ;;
	esac
	local gitdir left
	gitdir="$(git rev-parse --absolute-git-dir)"
	left="$(find "${gitdir}" -maxdepth 1 -name 'sops-rekey.*')"
	[[ -n "${left}" && -f "${left}/tree/.env" ]] || fail "test fixture: the killed run left no directory"

	rm .env
	run git checkout -- .env
	assert_eq "${RC}" "0" "git checkout exit status"
	[[ ! -e "${left}" ]] || fail "the directory of the killed rekey.sh is still there"
}

# The pid file sits next to the copies, not among them: a SOPS-managed
# file under a top-level directory "pid", or named "pid", is re-keyed.
test_rekey_files_named_like_its_pid_file() {
	new_repo repo
	mkdir pid
	printf 'A=1\n' >pid/x.env
	printf 'B=2\n' >pid.secret
	printf 'pid/*.env filter=sops diff=sops\n*.secret filter=sops diff=sops\n' >.gitattributes
	git add .gitattributes pid/x.env pid.secret
	git commit -q -m "secrets under pid/"
	write_sops_yaml "${AGE_PUB_B}"
	run "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "rekey.sh exit status"
	assert_contains "${OUT}" "re-keyed  pid/x.env" "rekey.sh output"
	assert_contains "${OUT}" "re-keyed  pid.secret" "rekey.sh output"
	assert_eq "$(stored pid/x.env | decrypt_as_b)" "A=1" "key B decrypts the staged blob"
}
