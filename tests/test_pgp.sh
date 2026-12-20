#!/usr/bin/env bash
# The main flows with PGP keys instead of age keys: the filters, the guard,
# preflight.sh and rekey.sh read and name the keys of a document whatever
# their kind. gpg works offline, so the tests make their own keys (two,
# without a passphrase, in a GnuPG home of their own: pgp_setup in
# tests/lib.sh) and skip themselves where gpg is missing.
# shellcheck disable=SC2154  # OUT/RC/TOOL/PGP_* come from tests/lib.sh

# stored_names_pgp <path> <format> <fingerprint> : the stored blob names
# that PGP key
stored_names_pgp() {
	if [[ "$2" == "dotenv" ]]; then
		assert_contains "$(stored "$1")" "__map_fp=$3" "PGP key in the stored blob ($2)"
	else
		assert_contains "$(stored "$1")" "\"fp\": \"$3\"" "PGP key in the stored blob ($2)"
	fi
}

# git add, commit, checkout, clone: the secret is stored for the PGP key
# of .sops.yaml, and every way back to the plaintext decrypts it with gpg.
test_pgp_add_commit_checkout_and_clone() {
	local format
	pgp_setup
	for format in json dotenv; do
		new_repo "${format}" "${format}"
		write_pgp_sops_yaml "${PGP_FP_A}"
		git add .sops.yaml
		git commit -q -m "PGP key A"

		printf 'TOKEN=hunter2\n' >.env
		run git add .env
		assert_eq "${RC}" "0" "git add (${format})"
		git commit -q -m "add .env"
		stored_names_pgp .env "${format}" "${PGP_FP_A}"
		assert_not_contains "$(stored .env)" "hunter2" "stored blob (${format})"
		assert_not_contains "$(stored .env)" "recipient" "no age key in the stored blob (${format})"
		assert_eq "$(plain_of_stored .env "${format}")" "TOKEN=hunter2" "sops decrypts the stored blob with gpg (${format})"
		run "${TOOL}/encryption-guard.sh"
		assert_eq "${RC}" "0" "the guard (${format})"

		rm .env
		run git checkout -- .env
		assert_eq "${RC}" "0" "git checkout (${format})"
		assert_eq "$(cat .env)" "TOKEN=hunter2" "the smudge filter decrypts (${format})"
		assert_eq "$(git status --porcelain)" "" "git status after the checkout (${format})"
		cd ..

		fresh_clone "${format}" "${format}-clone"
		run "${TOOL}/install.sh"
		assert_eq "${RC}" "0" "install.sh in a fresh clone (${format})"
		assert_eq "$(cat .env)" "TOKEN=hunter2" "install.sh decrypts the fresh clone (${format})"
		cd ..
	done
}

# One decryption per PGP key, and the file of the key that is missing is
# named, with what to check for PGP (and nothing about age).
test_pgp_preflight_checks_each_key_and_names_the_missing_one() {
	pgp_setup
	new_repo repo
	{
		printf 'creation_rules:\n'
		printf '  - path_regex: only-b\\.secret$\n    key_groups:\n      - pgp:\n          - %s\n' "${PGP_FP_B}"
		printf '  - path_regex: .*\n    key_groups:\n      - pgp:\n          - %s\n' "${PGP_FP_A}"
	} >.sops.yaml
	printf 'A=1\n' >.env
	printf 'A=1\n' >same-key.secret
	printf 'B=2\n' >only-b.secret
	git add .sops.yaml .env same-key.secret only-b.secret
	git commit -q -m "secrets for two PGP keys"

	run "${TOOL}/preflight.sh"
	assert_eq "${RC}" "0" "preflight.sh exit status with both keys"
	assert_contains "${OUT}" "decryption works (2 set(s) of keys checked)" "one decryption per key"

	run env GNUPGHOME="$(pgp_home only-a "${PGP_FP_A}")" "${TOOL}/preflight.sh"
	assert_eq "${RC}" "1" "preflight.sh exit status without key B"
	assert_contains "${OUT}" "sops cannot decrypt only-b.secret" "preflight.sh names the file of key B"
	assert_not_contains "${OUT}" "cannot decrypt .env" "preflight.sh output"
	assert_contains "${OUT}" "PGP: the secret key must be in your gpg keyring" "the hint for a PGP key"
	assert_not_contains "${OUT}" "age: the private key" "no hint for a kind of key the file does not use"
}

# rekey.sh puts a second PGP key of .sops.yaml into a stored secret.
test_pgp_rekey_adds_a_second_key() {
	pgp_setup
	new_repo repo
	write_pgp_sops_yaml "${PGP_FP_A}"
	printf 'A=1\n' >.env
	git add .sops.yaml .env
	git commit -q -m "add .env for PGP key A"
	write_pgp_sops_yaml "${PGP_FP_A}" "${PGP_FP_B}"
	git add .sops.yaml
	git commit -q -m "add PGP key B"
	assert_not_contains "$(stored .env)" "${PGP_FP_B}" "key B before the re-key"

	run "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "rekey.sh exit status"
	assert_contains "${OUT}" "re-keyed  .env" "rekey.sh output"
	stored_names_pgp .env json "${PGP_FP_A}"
	stored_names_pgp .env json "${PGP_FP_B}"
	assert_eq "$(stored .env | GNUPGHOME="$(pgp_home only-b "${PGP_FP_B}")" sops decrypt --input-type json --output-type binary)" \
		"A=1" "key B alone decrypts the staged blob"
	assert_eq "$(cat .env)" "A=1" "working copy is untouched"
	assert_eq "$(git status --porcelain)" "M  .env" "staged, nothing else"

	git commit -q -m "re-key for B"
	run "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "second run"
	assert_contains "${OUT}" "0 file(s) re-keyed" "second run output"
}

# The clean filter names the PGP keys a re-encryption adds and removes.
test_pgp_clean_names_the_keys_it_adds_or_removes() {
	pgp_setup
	new_repo repo
	write_pgp_sops_yaml "${PGP_FP_A}"
	printf 'A=1\n' >.env
	git add .sops.yaml .env
	git commit -q -m "add .env for PGP key A"

	write_pgp_sops_yaml "${PGP_FP_A}" "${PGP_FP_B}"
	printf 'A=2\n' >.env
	run git add .env
	assert_eq "${RC}" "0" "git add after key B was added"
	assert_contains "${OUT}" "keys of .env change with this version (from .sops.yaml): added: pgp ${PGP_FP_B}" "the added key is named"
	assert_not_contains "${OUT}" "removed:" "nothing removed"
	git commit -q -am "A=2, key B added"

	write_pgp_sops_yaml "${PGP_FP_B}"
	printf 'A=3\n' >.env
	run git add .env
	assert_eq "${RC}" "0" "git add after key A was removed"
	assert_contains "${OUT}" "removed: pgp ${PGP_FP_A}" "the removed key is named"
	assert_not_contains "${OUT}" "added:" "nothing added"
}

# Without the secret key, the smudge filter, the clean filter and
# install.sh say what to check for PGP, and nothing about age.
test_pgp_hints_without_the_secret_key() {
	local no_secret
	pgp_setup
	no_secret="$(pgp_home public-only)"
	new_repo origin
	write_pgp_sops_yaml "${PGP_FP_A}"
	printf 'A=1\n' >.env
	git add .sops.yaml .env
	git commit -q -m "add .env for PGP key A"

	# A checkout needs the smudge filter.
	rm .env
	run env GNUPGHOME="${no_secret}" git checkout -- .env
	assert_ne "${RC}" "0" "git checkout without the secret key"
	assert_contains "${OUT}" "smudge filter: cannot decrypt .env" "the smudge filter names the file"
	assert_contains "${OUT}" "PGP: the secret key must be in your gpg keyring" "smudge filter hint"
	assert_not_contains "${OUT}" "age: the private key" "smudge filter hint"
	git checkout -q -- .env
	assert_eq "$(cat .env)" "A=1" "the checkout with the key"

	# An edit: the clean filter decrypts the stored version to compare.
	printf 'A=2\n' >.env
	run env GNUPGHOME="${no_secret}" git add .env
	assert_ne "${RC}" "0" "git add without the secret key"
	assert_contains "${OUT}" "PGP: the secret key must be in your gpg keyring" "clean filter hint"
	assert_not_contains "${OUT}" "age: the private key" "clean filter hint"
	git checkout -q -- .env
	cd ..

	fresh_clone origin clone
	run env GNUPGHOME="${no_secret}" "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status without the secret key"
	assert_contains "${OUT}" "PGP: the secret key must be in your gpg keyring" "install.sh hint"
	assert_not_contains "${OUT}" "age: the private key" "install.sh hint"
}
