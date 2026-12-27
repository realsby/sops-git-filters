#!/usr/bin/env bash
# install.sh
# shellcheck disable=SC2154  # OUT/RC/TOOL/AGE_* come from tests/lib.sh

# The "already configured" shortcut must not skip filter.sops.required:
# without it git stages the plaintext when the clean filter fails.
test_install_restores_required_flag() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"

	git config --local --unset filter.sops.required
	"${TOOL}/install.sh"
	assert_eq "$(git config --local --get filter.sops.required)" "true" "filter.sops.required after re-install"

	# The consequence: a failing clean filter aborts instead of staging plaintext.
	mv .sops.yaml sops.yaml.off
	printf 'A=PLAINTEXT\n' >.env
	run git add .env
	assert_ne "${RC}" "0" "git add exit status"
	assert_not_contains "$(stored .env)" 'PLAINTEXT' "index blob"
}

# The same repair when install.sh cannot finish. Here sops is not on PATH
# (setup run outside the dev shell): install.sh stops, and the clean
# filter fails for the same reason.
test_install_restores_required_flag_when_it_stops_early() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"

	git config --local --unset filter.sops.required
	no_sops="$(path_with_only ../nosops git bash dirname)"
	run env PATH="${no_sops}" "${TOOL}/install.sh"
	assert_eq "${RC}" "1" "install.sh exit status without sops"
	assert_contains "${OUT}" "sops not found" "install.sh message"
	assert_eq "$(git config --local --get filter.sops.required)" "true" "filter.sops.required after a failed install"

	printf 'A=PLAINTEXT\n' >.env
	run env PATH="${no_sops}" git add .env
	assert_ne "${RC}" "0" "git add exit status"
	assert_not_contains "$(stored .env)" 'PLAINTEXT' "index blob"
}

# ... but only there. required=true without the two commands makes git
# fail on every SOPS-managed file, so a clone that never had the filters
# gets no setting at all from an install that stops.
test_install_that_stops_early_leaves_a_new_clone_unconfigured() {
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	cd ..

	fresh_clone origin clone
	run env PATH="$(path_with_only ../nosops git bash dirname)" "${TOOL}/install.sh"
	assert_eq "${RC}" "1" "install.sh exit status without sops"
	assert_eq "$(git config --local --get-regexp '^filter\.sops\.' || true)" "" "filter settings after a failed first install"
	assert_eq "$(git status --porcelain)" "" "git status still works"
}

# A filter.sops.process that outranks .git/config (GIT_CONFIG_COUNT,
# `git -c`, a worktree's config) stops install.sh with exit 1. A clone
# that never had the filters must come out of that unchanged: with
# filter.sops.required=true and no filter command, the first edit of a
# secret made `git status` and `git add` fail with exit 128 (audit A-03).
test_install_stopped_by_an_overriding_process_filter_leaves_a_new_clone_working() {
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	cd ..

	fresh_clone origin clone
	run env_with_config filter.sops.process cat "${TOOL}/install.sh"
	assert_eq "${RC}" "1" "install.sh exit status"
	assert_contains "${OUT}" "filter.sops.process is set outside" "install.sh message"
	assert_eq "$(git config --local --get-regexp '^filter\.sops\.' || true)" "" "filter settings after exit 1"
	[[ ! -e "$(git rev-parse --git-common-dir)/sops-git-filters" ]] || fail "exit 1 left the scripts under .git/"

	printf 'A=2\n' >>.env
	run git status --short
	assert_eq "${RC}" "0" "git status after an edit of the secret"
	assert_eq "${OUT}" " M .env" "git status after an edit of the secret"

	# The same with a clean or smudge command that is there for this one
	# run only: it is no setup to keep fail-closed.
	git checkout -q -- .env
	run env_with_config filter.sops.smudge cat \
		env PATH="$(path_with_only ../nosops git bash dirname)" "${TOOL}/install.sh"
	assert_eq "${RC}" "1" "install.sh exit status without sops"
	assert_eq "$(git config --local --get-regexp '^filter\.sops\.' || true)" "" "filter settings after exit 1"
}

# The one exit 1 that comes after the settings are written: a filter
# command in a config file that outranks .git/config. The settings are in
# .git/config and work; the message says what was left undone.
test_install_stopped_by_an_overriding_smudge_filter_says_what_it_left() {
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	cd ..

	fresh_clone origin clone
	run env_with_config filter.sops.smudge cat "${TOOL}/install.sh"
	assert_eq "${RC}" "1" "install.sh exit status"
	assert_contains "${OUT}" "another git config file overrides" "install.sh message"
	assert_contains "${OUT}" "no hooks were installed and no file was decrypted" "install.sh message"
	assert_eq "$(git config --local --get filter.sops.required)" "true" "filter.sops.required"
	assert_eq "$(git config --local --get filter.sops.clean)" "${INSTALLED_CMD_PREFIX}/clean-filter.sh %f" "clean filter command"
	[[ ! -e "$(git rev-parse --git-path hooks)/post-checkout" ]] || fail "a hook was installed"

	printf 'A=2\n' >.env
	run git status --short
	assert_eq "${RC}" "0" "git status after an edit of the secret"
	git add .env
	assert_contains "$(stored .env)" 'ENC[AES256_GCM,data:' "index blob"
	assert_not_contains "$(stored .env)" 'A=2' "index blob"

	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status without the override"
	assert_contains "$(cat "$(git rev-parse --git-path hooks)/post-checkout")" 'managed by sops-git-filters' "the hook"
}

# filter.<driver>.process takes precedence over clean/smudge.
test_install_removes_local_process_filter() {
	new_repo repo
	git config --local filter.sops.process "some-other-tool"
	"${TOOL}/install.sh"
	run git config --local --get filter.sops.process
	assert_ne "${RC}" "0" "filter.sops.process is gone from .git/config"
}

test_install_refuses_inherited_process_filter() {
	new_repo repo
	git config --global filter.sops.process "some-other-tool"
	run "${TOOL}/install.sh"
	git config --global --unset filter.sops.process
	assert_ne "${RC}" "0" "install.sh exit status"
	assert_contains "${OUT}" "filter.sops.process" "install.sh message"
}

# A .sops-filter.conf may set SOPS_FILE_MODE only and keep the default format.
test_install_accepts_conf_without_store_format() {
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	printf '# widen for a deploy daemon\nSOPS_FILE_MODE=640\n' >.sops-filter.conf
	git add .sops-filter.conf
	git commit -q -m "add .env and a conf without SOPS_STORE_FORMAT"
	cd ..

	fresh_clone origin clone
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status"
	assert_ne "$(git config --local --get filter.sops.clean || true)" "" "filter.sops.clean"
	assert_eq "$(cat .env)" "A=1" "working copy after install.sh"
}

# Up to 3.10.2 sops can store a whole file in clear, up to 3.11.0 it
# reads no key from a key file that holds a post-quantum one, and up to
# 3.12.2 it does not keep to the Vault addresses a clone allows (see
# lib.sh).
test_install_refuses_old_sops() {
	local version
	new_repo repo
	stub ../fakebin sops <<'STUB'
case " $* " in
*" --version "*) echo "sops ${FAKE_SOPS_VERSION}"; exit 0 ;;
esac
exec "${REAL}" "$@"
STUB
	for version in 3.10.2 3.11.0 3.12.1 3.12.2; do
		git config --local --unset filter.sops.required
		run env PATH="${PWD}/../fakebin:${PATH}" FAKE_SOPS_VERSION="${version}" "${TOOL}/install.sh"
		assert_eq "${RC}" "1" "install.sh exit status (sops ${version})"
		assert_contains "${OUT}" "sops ${version} is too old; sops-git-filters needs 3.13.0 or newer" "install.sh message"
		assert_contains "${OUT}" "Before 3.13.0, sops does not keep to the Vault addresses this clone allows" "install.sh says why"
		# Refused, but an existing setup is fail-closed again.
		assert_eq "$(git config --local --get filter.sops.required)" "true" "filter.sops.required after a refused install (sops ${version})"
	done
	run env PATH="${PWD}/../fakebin:${PATH}" FAKE_SOPS_VERSION=3.13.0 "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status (sops 3.13.0)"
}

# An incomplete copy of the tool (lib.sh was not copied along): install.sh
# stops at once. The flag is restored before that, and the copy under
# .git/ that an earlier run installed keeps working.
test_install_restores_required_flag_with_an_incomplete_copy() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"

	git config --local --unset filter.sops.required
	mv "${TOOL}/lib.sh" "${TOOL}/lib.sh.off"
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "1" "install.sh exit status without lib.sh"
	assert_contains "${OUT}" "lib.sh is missing" "install.sh message"
	assert_eq "$(git config --local --get filter.sops.required)" "true" "filter.sops.required after a failed install"

	printf 'A=PLAINTEXT\n' >.env
	run git add .env
	assert_eq "${RC}" "0" "git add with the installed copy"
	assert_contains "$(stored .env)" 'ENC[AES256_GCM,data:' "index blob"
	assert_not_contains "$(stored .env)" 'PLAINTEXT' "index blob"

	# The same with one of the other scripts git needs.
	mv "${TOOL}/lib.sh.off" "${TOOL}/lib.sh"
	mv "${TOOL}/smudge-filter.sh" "${TOOL}/smudge-filter.sh.off"
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "1" "install.sh exit status without smudge-filter.sh"
	assert_contains "${OUT}" "smudge-filter.sh is missing" "install.sh message"
}

# A secret that was committed before the filter existed stays plaintext
# in git. install.sh must say so, not blame the keys.
test_install_reports_plaintext_tracked_before_adoption() {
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

	run "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status"
	assert_contains "${OUT}" "NOT ENCRYPTED IN GIT" "install.sh report"
	assert_contains "${OUT}" ".env  (index and HEAD)" "install.sh report"
	assert_not_contains "${OUT}" "Could not decrypt .env" "the misleading key warning"
	assert_eq "$(git config --local --get filter.sops.required)" "true" "filters are installed all the same"

	# The fix the report prints.
	git add --renormalize -- .env
	assert_contains "$(stored .env)" 'ENC[AES256_GCM,data:' "blob after --renormalize"
	assert_not_contains "$(stored .env)" 'legacy' "blob after --renormalize"
	git commit -q -m "encrypt .env"
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status once the file is encrypted"
	assert_not_contains "${OUT}" "a SOPS document" "plaintext is no SOPS document"
}

# A SOPS document in a shape the check refuses (keys both in key_groups
# and outside it), committed: a fresh clone keeps its ciphertext, and
# install.sh names it as a SOPS document. git add stores that ciphertext
# unchanged instead of encrypting it again (it would decrypt to
# ciphertext), and the repair the report prints stores the plaintext.
refused_document_in_a_fresh_clone() { # <json|dotenv>
	local format="$1" oid args
	if [[ "${format}" == "json" ]]; then
		args=(--input-type json --output-type binary)
	else
		args=(--input-type dotenv --output-type dotenv)
	fi
	new_repo origin "${format}"
	printf 'PW=hunter2\n' >key.secret
	git add key.secret
	stored key.secret | hide_a_key "${format}" "${AGE_PUB_B}" >../hidden
	oid="$(git hash-object -w --no-filters -- ../hidden)"
	git update-index --cacheinfo "100644,${oid},key.secret"
	git commit -q --no-verify -m "a key in key_groups"
	cd ..

	fresh_clone origin clone
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status (${format})"
	assert_contains "${OUT}" "key.secret  (index and HEAD)  [" "install.sh names the file (${format})"
	assert_contains "${OUT}" "a SOPS document in the ${format} format]" "install.sh names it a SOPS document (${format})"
	assert_contains "${OUT}" "decrypt it in place first:"$'\n'"        sops decrypt --in-place ${args[*]} <file>" "the repair (${format})"
	assert_eq "$(git hash-object --no-filters -- key.secret)" "${oid}" "the working copy keeps the ciphertext (${format})"

	# git add alone: the blob stays as it is, not encrypted again.
	run git add --renormalize -- key.secret
	assert_eq "${RC}" "0" "git add --renormalize (${format})"
	assert_contains "${OUT}" "holds the SOPS document git holds, in a shape this tool refuses" "the clean filter's note (${format})"
	assert_eq "$(blob_id key.secret)" "${oid}" "git add does not encrypt the ciphertext again (${format})"
	assert_eq "$(git status --porcelain)" "" "git status (${format})"

	# The repair the report prints.
	sops decrypt --in-place "${args[@]}" key.secret
	git add --renormalize -- key.secret
	assert_eq "$(plain_of_stored key.secret "${format}")" "PW=hunter2" "the stored version decrypts to the secret (${format})"
	assert_not_contains "$(stored key.secret)" "${AGE_PUB_B}" "the stored version names the hidden key (${format})"
	run "${TOOL}/encryption-guard.sh"
	assert_eq "${RC}" "0" "guard exit status after the repair (${format})"
}

test_install_names_the_repair_of_a_refused_sops_document() {
	refused_document_in_a_fresh_clone json
	cd ..
	mkdir dotenv && cd dotenv || exit 1
	refused_document_in_a_fresh_clone dotenv
}

# The commit holds plaintext, the index already holds ciphertext, and
# then the storage format is changed. The report on the format must not
# hide that the committed version is readable.
test_install_reports_a_plaintext_commit_behind_the_other_format() {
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
	run "${TOOL}/install.sh"
	git add --renormalize -- .env
	assert_contains "$(stored .env)" 'ENC[AES256_GCM,data:' "index blob after --renormalize"

	printf 'SOPS_STORE_FORMAT=dotenv\n' >.sops-filter.conf
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status"
	assert_contains "${OUT}" "STORED IN THE OTHER FORMAT" "install.sh report"
	assert_contains "${OUT}" "NOT ENCRYPTED IN GIT" "install.sh report"
	assert_contains "${OUT}" ".env  (HEAD)" "install.sh report"
	assert_not_contains "${OUT}" "nothing leaked" "install.sh report"
	assert_not_contains "${OUT}" "legacy" "install.sh output"
}

# A storage-format change that is not finished: the blobs are encrypted,
# in the old format. Not plaintext, but still something to do.
test_install_reports_unfinished_format_change() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env (json)"

	printf 'SOPS_STORE_FORMAT=dotenv\n' >.sops-filter.conf
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status"
	assert_contains "${OUT}" "STORED IN THE OTHER FORMAT" "install.sh report"
	assert_not_contains "${OUT}" "NOT ENCRYPTED IN GIT" "install.sh report"
}

# No key, no decryption: the caller must be able to tell from the exit status.
test_install_exits_3_when_it_cannot_decrypt() {
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	cd ..

	fresh_clone origin clone
	run env SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status without the key"
	assert_contains "${OUT}" "STILL ENCRYPTED IN THE WORKING TREE" "install.sh report"
	assert_contains "${OUT}" "- .env" "install.sh report"
	assert_contains "${OUT}" "data key" "sops' own error is shown"
	assert_eq "$(git config --local --get filter.sops.required)" "true" "filters are installed all the same"
	assert_eq "$(git status --porcelain)" "" "git status with ciphertext in the working copy"

	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status with the key"
	assert_eq "$(cat .env)" "A=1" "working copy"
}

# An index git cannot read: install.sh said "no tracked files carry
# filter=sops yet" and exited 0, and harden-permissions.sh "0 SOPS-managed
# file(s) set to 600"; the secrets stayed ciphertext or 0644. A stand-in
# git fails to list the managed files, as git does with such an index:
# at once, or after the first entry (a list cut short).
test_install_fails_when_git_cannot_list_the_files() {
	new_repo origin
	printf 'A=1\n' >.env
	printf 'B=2\n' >b.secret
	git add .env b.secret
	git commit -q -m "two secrets"
	cd ..

	fresh_clone origin clone
	stub ../fakebin git <<'STUB'
case " $* " in
*" ls-files "*":(attr:filter=sops)"*)
	if [[ "${SGF_STUB_MODE}" == "short" ]]; then
		"${REAL}" "$@" | { IFS= read -r -d '' first && printf '%s\0' "${first}"; }
	fi
	echo "fatal: simulated ls-files failure" >&2
	exit 128
	;;
esac
exec "${REAL}" "$@"
STUB
	run env SGF_STUB_MODE=none PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/install.sh"
	assert_eq "${RC}" "1" "install.sh exit status"
	assert_contains "${OUT}" "simulated ls-files failure" "git's message"
	assert_contains "${OUT}" "Error: git could not list the tracked files and their attributes" "install.sh message"
	assert_not_contains "${OUT}" "no tracked files carry" "install.sh message"
	assert_contains "$(cat .env)" "ENC[AES256_GCM,data:" "working copy of .env"

	run env SGF_STUB_MODE=none PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/harden-permissions.sh"
	assert_eq "${RC}" "1" "harden-permissions.sh exit status"
	assert_contains "${OUT}" "Error: git could not list the tracked files and their attributes" "harden-permissions.sh message"
	assert_not_contains "${OUT}" "SOPS-managed file(s)" "harden-permissions.sh message"

	run env SGF_STUB_MODE=short PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/install.sh"
	assert_eq "${RC}" "1" "install.sh exit status with a list cut short"
	assert_contains "${OUT}" "Error: git could not list the tracked files and their attributes" "install.sh message with a list cut short"
	assert_eq "$(cat .env)" "A=1" "the file git listed"
	assert_contains "$(cat b.secret)" "ENC[AES256_GCM,data:" "the file git did not list"
	run env SGF_STUB_MODE=short PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/harden-permissions.sh"
	assert_eq "${RC}" "1" "harden-permissions.sh exit status with a list cut short"

	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status with a git that works"
	assert_eq "$(cat .env b.secret)" "$(printf 'A=1\nB=2')" "working copies"
}

# A fresh clone writes the ciphertext with the umask's mode (0644), and
# the decryption pass of install.sh wrote the plaintext into that file.
# Other users could read it until harden-permissions.sh ran, and a reader
# who opened it before could read it after that too; a hardening that
# failed went unnoticed (exit status 0). The plaintext now goes into a
# new file of mode 0600. Here the hardening fails, and the exit status
# is 3. (Where the file system keeps no modes, the mode checks and the
# early reader are left out.)
test_install_writes_the_plaintext_into_a_new_file() {
	local held=""
	new_repo origin
	printf 'A=1\n' >.env
	printf 'B=2\n' >run.secret
	chmod +x run.secret
	git add .env run.secret
	git commit -q -m "two secrets"
	cd ..

	umask 022
	fresh_clone origin clone
	assert_mode .env "644" "test fixture: mode of the checkout"
	printf '#!/usr/bin/env bash\necho "harden-permissions.sh: simulated failure" >&2\nexit 1\n' >"${TOOL}/harden-permissions.sh"
	if file_modes_work; then
		exec 3<.env
	fi
	run "${TOOL}/install.sh"
	if file_modes_work; then
		held="$(cat <&3)"
		exec 3<&-
	fi
	assert_eq "${RC}" "3" "install.sh exit status"
	assert_contains "${OUT}" "simulated failure" "harden-permissions.sh ran"
	assert_contains "${OUT}" "HARDENING OF FILE MODES FAILED" "install.sh report"
	assert_eq "$(cat .env run.secret)" "$(printf 'A=1\nB=2')" "working copies"
	assert_mode .env "600" "mode of .env"
	assert_mode run.secret "700" "mode of the executable secret"
	assert_not_contains "${held}" "A=1" "what a reader who opened .env before sees"
	assert_eq "$(git status --porcelain)" " M ${TOOL}/harden-permissions.sh" "git status (the stand-in only)"
	assert_eq "$(find "$(installed_dir)" -name 'plaintext.*')" "" "new files left under the git directory"
}

# A secret in a directory whose files get a deploy group (a setgid
# directory), with SOPS_FILE_MODE=640. The new file under the git
# directory got the group of the git directory, mv kept it, and the
# hardening opened it to that group: the deploy group lost access, and
# another group could read the plaintext. It must take the group of the
# working copy. Needs a second group of the user, besides the one a new
# file under the git directory gets.
test_install_keeps_the_group_of_the_working_copy() {
	local base other="" gid
	needs_file_modes
	new_repo origin
	printf 'SOPS_FILE_MODE=640\n' >.sops-filter.conf
	mkdir deploy
	printf 'A=1\n' >deploy/.env
	git add .sops-filter.conf deploy/.env
	git commit -q -m "a secret for the deploy group"
	cd ..

	fresh_clone origin clone
	: >.git/probe
	base="$(group_of .git/probe)"
	rm -f .git/probe
	for gid in $(id -G); do
		if [[ "${gid}" != "${base}" ]]; then
			other="${gid}"
			break
		fi
	done
	[[ -n "${other}" ]] || skip "the user is in one group only (id -G: $(id -G))"
	chgrp "${other}" deploy deploy/.env
	chmod g+s deploy
	assert_eq "$(group_of deploy/.env)" "${other}" "test fixture: group of the working copy"

	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status"
	assert_eq "$(cat deploy/.env)" "A=1" "working copy"
	assert_eq "$(group_of deploy/.env)" "${other}" "group of the decrypted file"
	assert_mode deploy/.env "640" "mode of the decrypted file"
}

# The new file cannot take the place of the working copy (a directory
# you cannot write to): the working copy keeps the ciphertext, the new
# file is gone, and the file is listed. A stand-in mv refuses to move a
# file onto .env.
test_install_leaves_the_ciphertext_when_it_cannot_replace_the_file() {
	new_repo origin
	printf 'A=1\n' >.env
	printf 'B=2\n' >b.secret
	git add .env b.secret
	git commit -q -m "two secrets"
	cd ..

	fresh_clone origin clone
	stub ../bin mv <<'STUB'
if [[ "${!#}" == */.env ]]; then
	echo "mv: simulated failure" >&2
	exit 1
fi
exec "${REAL}" "$@"
STUB
	run env PATH="${PWD}/../bin:${PATH}" "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status"
	assert_contains "${OUT}" "mv: simulated failure" "the message of mv"
	assert_contains "${OUT}" "NOT DECRYPTED: FILE NOT REPLACED" "install.sh report"
	assert_contains "${OUT}" "   - .env" "install.sh report"
	assert_not_contains "${OUT}" "   - b.secret" "install.sh report"
	assert_contains "$(cat .env)" "ENC[AES256_GCM,data:" "working copy of .env"
	assert_eq "$(cat b.secret)" "B=2" "working copy of b.secret"
	assert_eq "$(git status --porcelain -- .env)" "" "git status of .env"
	assert_eq "$(git status --porcelain --untracked-files=all)" "" "git status (no new file left behind)"
	assert_eq "$(find "$(installed_dir)" -name 'plaintext.*')" "" "new files left under the git directory"
}

# With no SOPS-managed file yet, install.sh suggests a line for
# .gitattributes: the one the example recommends, merge=sops included,
# or the first merge of a secret dies half-way.
test_install_suggests_the_recommended_attributes_line() {
	local line
	new_repo repo
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status"
	line="$(awk '$1 == ".env" { $1 = $1; print; exit }' "${SGF_TOOL_DIR}/examples/gitattributes")"
	assert_eq "${line}" ".env filter=sops diff=sops merge=sops -text" "test fixture: the example line"
	assert_contains "${OUT}" "Add lines like:  ${line}" "install.sh hint"
}

# dotenv, several files: while one is decrypted git re-checks the others,
# which still hold ciphertext. That must not fail.
test_install_decrypts_several_dotenv_files() {
	new_repo origin dotenv
	printf 'A=1\n' >.env
	printf 'B=2\n' >b.secret
	printf 'C=3\n' >c.secret
	git add .env b.secret c.secret
	git commit -q -m "three secrets"
	cd ..

	fresh_clone origin clone
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status"
	assert_not_contains "${OUT}" "Could not refresh index stat" "install.sh output"
	assert_eq "$(git status --porcelain)" "" "git status"
	assert_eq "$(cat .env b.secret c.secret)" "$(printf 'A=1\nB=2\nC=3')" "working copies"
}

# A pathspec setting the caller exported (GIT_LITERAL_PATHSPECS=1 also
# comes from `git --literal-pathspecs`) must not hide the secrets from
# install.sh's decrypt pass or from preflight.sh.
test_install_and_preflight_ignore_pathspec_settings_of_the_caller() {
	needs_file_name ':(literal)b.secret'
	new_repo origin
	printf 'A=1\n' >.env
	printf 'B=2\n' >':(literal)b.secret'
	git add -- .env './:(literal)b.secret'
	git commit -q -m "two secrets"
	cd ..

	fresh_clone origin clone
	run env GIT_LITERAL_PATHSPECS=1 "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status"
	assert_eq "$(cat .env ':(literal)b.secret')" "$(printf 'A=1\nB=2')" "working copies"
	assert_eq "$(git status --porcelain)" "" "git status"

	local setting
	for setting in GIT_LITERAL_PATHSPECS=1 "GIT_GLOB_PATHSPECS=1 GIT_NOGLOB_PATHSPECS=1"; do
		# shellcheck disable=SC2086  # one or two settings
		run env ${setting} "${TOOL}/preflight.sh"
		assert_eq "${RC}" "0" "preflight.sh exit status with ${setting}"
		assert_contains "${OUT}" "decryption works (1 set(s) of keys checked)" "preflight.sh with ${setting}"
	done
}

# The permission hook chmods a secret right after git wrote it. That
# changes the file's inode change time, and git took the secret for
# locally modified: a rebase stopped with "Your local changes to the
# following files would be overwritten by merge" whenever the chmod
# landed in a later second than the checkout. Here the hook is slowed
# down, so that it always does.
test_install_makes_rebase_survive_the_permission_hook() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "base"
	git checkout -q -b feature
	printf 'A=2\n' >.env
	git add .env
	git commit -q -m "feature: change the secret"
	git checkout -q main
	printf 'x\n' >other.txt
	git add other.txt
	git commit -q -m "main: something else"
	git checkout -q feature

	hook="$(git rev-parse --git-path hooks)/post-checkout"
	mv "${hook}" "${hook}.real"
	# shellcheck disable=SC2016  # $0 and $@ belong to the hook
	printf '#!/bin/sh\nsleep 1\nexec "$0.real" "$@"\n' >"${hook}"
	chmod +x "${hook}"

	run git rebase main
	assert_eq "${RC}" "0" "git rebase exit status"
	assert_eq "$(cat .env)" "A=2" "working copy after the rebase"
	assert_eq "$(git status --porcelain)" "" "git status"
}

# core.trustctime is written once. A value that is already there stays.
test_install_sets_trustctime_unless_it_is_set() {
	new_repo repo
	assert_eq "$(git config --local --get core.trustctime)" "false" "core.trustctime after install.sh"

	git config --local core.trustctime true
	"${TOOL}/install.sh"
	assert_eq "$(git config --local --get core.trustctime)" "true" "a core.trustctime that was set by hand"
}

# An exported CDPATH must not change where the scripts find themselves.
# With it, `cd utilities/sops-git-filters` can land in another directory
# of that name, and bash prints the path, so `$(cd ... && pwd)` returns
# two lines. The scripts run here through the relative path ${TOOL}.
test_install_ignores_cdpath() {
	mkdir -p "decoy/${TOOL}"
	decoy="$(CDPATH='' cd -- decoy && pwd)"
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	cd ..

	fresh_clone origin clone
	run env CDPATH="${decoy}" "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status with CDPATH set"
	assert_eq "$(git config --local --get filter.sops.clean)" "${INSTALLED_CMD_PREFIX}/clean-filter.sh %f" "clean filter command"
	assert_not_contains "$(git config --local --list)" "decoy" "git config"
	assert_eq "$(installed_source)" "${TOOL}" "the checkout of the tool, as recorded"
	cmp "${TOOL}/clean-filter.sh" "$(installed_dir)/clean-filter.sh" || fail "the installed copy does not come from the checkout"
	assert_eq "$(cat .env)" "A=1" "working copy"

	printf 'A=PLAINTEXT\n' >.env
	run env CDPATH="${decoy}" git add .env
	assert_eq "${RC}" "0" "git add exit status with CDPATH set"
	assert_contains "$(stored .env)" 'ENC[AES256_GCM,data:' "index blob"
	assert_not_contains "$(stored .env)" 'PLAINTEXT' "index blob"
	run env CDPATH="${decoy}" git commit -q -m "change .env"
	assert_eq "${RC}" "0" "git commit exit status with CDPATH set"

	run env CDPATH="${decoy}" "${TOOL}/rekey.sh" --help
	assert_not_contains "${OUT}" "lib.sh is missing" "rekey.sh output"
}

# The re-smudge pass holds the plaintext in a shell variable too. A stored
# version with NUL bytes (written without the clean filter) must not be
# written to the working tree without them (audit F9).
test_install_does_not_write_a_file_with_nul_bytes_damaged() {
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	printf 'a\0b\n' | sops encrypt --input-type binary --output-type json \
		--filename-override bin.secret >../bin.enc
	git update-index --add --cacheinfo "100644,$(git hash-object -w ../bin.enc),bin.secret"
	git commit -q -m "a text secret and a binary one"
	cd ..

	fresh_clone origin clone
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status"
	assert_contains "${OUT}" "NUL BYTES IN THE CONTENT" "install.sh report"
	assert_contains "${OUT}" "- bin.secret" "install.sh report"
	assert_eq "$(cat .env)" "A=1" "the text secret is decrypted"
	assert_eq "$(git hash-object --no-filters bin.secret)" "$(blob_id bin.secret)" "the binary one is left as ciphertext"
	assert_eq "$(git status --porcelain)" "" "git status"
}

# The re-smudge pass writes the plaintext where the working copy is. A
# working copy that is a symlink, that lies in a directory reached
# through one, or that has a second name (a hard link) leads out of the
# working tree: there it is left as ciphertext and reported (audit A-06,
# A-14). Git does not follow such a path either. The permission pass
# does not chmod through a symlinked directory.
test_install_does_not_write_through_a_link() {
	needs_symlinks
	new_repo origin
	mkdir secrets
	printf 'A=1\n' >.env
	printf 'B=2\n' >secrets/app.secret
	printf 'C=3\n' >hard.secret
	printf 'D=4\n' >plain.secret
	git add .env secrets/app.secret hard.secret plain.secret
	git commit -q -m "four secrets"
	cd ..

	fresh_clone origin clone
	mkdir ../outside
	# The working copy itself is a symlink to a copy of the ciphertext.
	cp .env ../outside/target.txt
	rm .env
	ln -s ../outside/target.txt .env
	# A directory on the path is a symlink.
	mv secrets/app.secret ../outside/app.secret
	rmdir secrets
	ln -s ../outside secrets
	# A second name, outside the working tree.
	ln hard.secret ../outside/hard.txt
	chmod 644 ../outside/target.txt ../outside/app.secret

	run "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status"
	assert_contains "${OUT}" "REACHED THROUGH A LINK" "install.sh report"
	local name
	for name in .env secrets/app.secret hard.secret; do
		assert_contains "${OUT}" "   - ${name}" "install.sh report"
		assert_not_contains "${OUT}" "Re-smudged ${name}" "install.sh output"
	done
	assert_eq "$(git hash-object --no-filters ../outside/target.txt)" "$(blob_id .env)" "the target of the symlink"
	assert_eq "$(git hash-object --no-filters ../outside/app.secret)" "$(blob_id secrets/app.secret)" "the file in the symlinked directory"
	assert_eq "$(git hash-object --no-filters ../outside/hard.txt)" "$(blob_id hard.secret)" "the other name of the hard link"
	assert_mode ../outside/target.txt "644" "mode of the target of the symlink"
	assert_mode ../outside/app.secret "644" "mode of the file in the symlinked directory"
	[[ -L .env && -L secrets ]] || fail "a symlink was replaced"
	# The secret without a link is decrypted as before.
	assert_contains "${OUT}" "Re-smudged plain.secret" "install.sh output"
	assert_eq "$(cat plain.secret)" "D=4" "working copy of the secret without a link"
	assert_mode plain.secret "600" "mode of the secret without a link"
}

# cr_bytes <file> : how many CR bytes the file holds
cr_bytes() {
	tr -cd '\r' <"$1" | wc -c | tr -d ' '
}

# core.autocrlf=true and no -text: a clone made before the filters were
# set up holds the ciphertext with CRLF line endings. Without its CRs it
# is the stored blob, and install.sh decrypts it, as it decrypts an LF
# copy (audit A-07); before, it left the ciphertext there and exited 0.
# install.sh runs from the checkout of the tool here: the clone holds
# the scripts with CRLF line endings too, and bash cannot run them.
test_install_decrypts_a_crlf_checkout_of_the_ciphertext() {
	local format
	for format in json dotenv; do
		new_repo "origin-${format}" "${format}"
		printf 'A=1\nB=2\n' >.env
		git add .env
		git commit -q -m "add .env"
		cd ..
		git clone -q -c core.autocrlf=true "origin-${format}" "clone-${format}"
		cd "clone-${format}" || exit 1
		assert_ne "$(cr_bytes .env)" "0" "CR bytes in the ciphertext of the clone (${format})"

		run "${SGF_TOOL_DIR}/install.sh"
		assert_eq "${RC}" "0" "install.sh exit status (${format})"
		assert_contains "${OUT}" "Re-smudged .env" "install.sh output (${format})"
		assert_eq "$(cat .env)" "$(printf 'A=1\nB=2')" "working copy (${format})"
		assert_eq "$(cr_bytes .env)" "0" "CR bytes in the plaintext (${format})"
		assert_mode .env "600" "mode (${format})"
		assert_eq "$(git status --porcelain)" "" "git status (${format})"
		cd ..
	done
}

# With -text, as examples/gitattributes has it, git converts no line
# endings: no CR in the ciphertext of a new clone, none in the
# plaintext, and a later checkout of a dotenv secret decrypts (sops
# cannot read a dotenv document with CRLF line endings).
test_install_with_the_example_attributes_and_autocrlf() {
	new_repo origin dotenv
	cp "${SGF_TOOL_DIR}/examples/gitattributes" .gitattributes
	printf 'A=1\n' >.env
	git add .gitattributes .env
	git commit -q -m "add .env with the example attributes"
	printf 'A=2\n' >.env
	git commit -q -am "change .env"
	cd ..
	git clone -q -c core.autocrlf=true origin clone
	cd clone || exit 1
	assert_eq "$(cr_bytes .env)" "0" "CR bytes in the ciphertext of the clone"

	run "${SGF_TOOL_DIR}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status"
	assert_eq "$(cat .env)" "A=2" "working copy"
	assert_eq "$(cr_bytes .env)" "0" "CR bytes in the plaintext"

	run git checkout -q HEAD~1
	assert_eq "${RC}" "0" "git checkout of the earlier version"
	assert_eq "$(cat .env)" "A=1" "working copy after the checkout"
	assert_eq "$(cr_bytes .env)" "0" "CR bytes after the checkout"
	assert_eq "$(git status --porcelain)" "" "git status"
}

# ── A secret in clear that a killed install.sh left behind ────
# install.sh writes the plaintext of a secret into a new file next to
# the installed copy and renames it over the working copy. Killed in
# between (kill -9, a power loss), it leaves that file. The next
# install.sh and the next checkout of a secret remove it once its run
# is over. The file of a run that is alive stays.

# plaintext_left_behind <installed dir> : a file of a run that is over,
# one of a run that is alive, one from years ago, and two with the name
# install.sh of v4.1.0 and v5.0.0 gave them (no process id): one of half
# an hour ago, one of now. And three files from years ago with a name
# install.sh never gives: they are someone else's. Sets PLAIN_LIVE_PID,
# the process that stands for the run that is alive: kill it at the end.
PLAIN_LIVE_PID=""
PLAIN_GONE_PID=""
plaintext_left_behind() {
	local gone
	sleep 60 &
	PLAIN_LIVE_PID=$!
	(:) &
	gone=$!
	wait "${gone}"
	printf 'A=what a killed run left\n' >"$1/plaintext.${gone}.DEAD01"
	printf 'A=the run is about to rename this\n' >"$1/plaintext.${PLAIN_LIVE_PID}.LIVE01"
	printf 'A=from years ago\n' >"$1/plaintext.${PLAIN_LIVE_PID}.OLD001"
	touch -t 202001010000 "$1/plaintext.${PLAIN_LIVE_PID}.OLD001"
	printf 'A=what a killed run of v5.0.0 left\n' >"$1/plaintext.OLDNAM"
	touch -t "$(minutes_ago 30)" "$1/plaintext.OLDNAM"
	printf 'A=a run of v5.0.0 is about to rename this\n' >"$1/plaintext.NEWNAM"
	printf 'notes\n' >"$1/plaintext.txt"
	printf 'notes\n' >"$1/plaintext.${gone}.txt"
	printf 'notes\n' >"$1/plaintext.notes.ABCDEF"
	touch -t 202001010000 "$1/plaintext.txt" "$1/plaintext.${gone}.txt" "$1/plaintext.notes.ABCDEF"
	PLAIN_GONE_PID="${gone}"
}

# assert_plaintext_swept <installed dir> <who> : what plaintext_left_behind
# made, after a sweep
assert_plaintext_swept() {
	local name
	for name in "${PLAIN_GONE_PID}.DEAD01" "${PLAIN_LIVE_PID}.OLD001" OLDNAM; do
		[[ ! -e "$1/plaintext.${name}" ]] || fail "$2: plaintext.${name} is still there"
	done
	for name in "${PLAIN_LIVE_PID}.LIVE01" NEWNAM txt "${PLAIN_GONE_PID}.txt" notes.ABCDEF; do
		[[ -f "$1/plaintext.${name}" ]] || fail "$2: plaintext.${name} was removed"
	done
}

test_install_removes_the_plaintext_a_killed_run_left_behind() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "a secret"
	plaintext_left_behind "$(installed_dir)"

	run "${TOOL}/install.sh"
	local first_rc="${RC}" first="${OUT}"
	run "${TOOL}/install.sh"
	kill "${PLAIN_LIVE_PID}" 2>/dev/null || true
	assert_not_contains "${OUT}" "Removed" "a second run of install.sh"
	RC="${first_rc}"
	OUT="${first}"
	assert_eq "${RC}" "0" "install.sh exit status"
	assert_plaintext_swept "$(installed_dir)" "install.sh"
	assert_contains "${OUT}" ".DEAD01: an install.sh that was killed left it behind, with a secret in clear." "install.sh names what it removed"
	assert_contains "${OUT}" ".OLD001: an install.sh that was killed left it behind" "install.sh names what it removed"
	assert_contains "${OUT}" "plaintext.OLDNAM: an install.sh that was killed left it behind" "install.sh names what it removed"
	assert_not_contains "${OUT}" "LIVE01" "install.sh output"
	assert_not_contains "${OUT}" "NEWNAM" "install.sh output"
	assert_not_contains "${OUT}" "plaintext.txt" "install.sh output"
	assert_not_contains "${OUT}" "A=what a killed run left" "install.sh output"
}

test_install_a_checkout_removes_the_plaintext_a_killed_run_left_behind() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "a secret"
	plaintext_left_behind "$(installed_dir)"

	rm .env
	run git checkout -- .env
	kill "${PLAIN_LIVE_PID}" 2>/dev/null || true
	assert_eq "${RC}" "0" "git checkout exit status"
	assert_eq "${OUT}" "" "git checkout output"
	assert_eq "$(cat .env)" "A=1" "working copy"
	assert_plaintext_swept "$(installed_dir)" "the smudge filter"
}

# The real thing: install.sh is killed at the rename. The file it leaves
# holds the secret and the process id of that run, and the next run
# removes it and decrypts the working copy.
test_install_killed_at_the_rename_leaves_a_file_the_next_run_removes() {
	local left
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "a secret"
	cd ..
	fresh_clone origin clone
	stub ../fakebin mv <<'STUB'
case " $* " in
*"/plaintext."*)
	kill -9 "${PPID}"
	exit 137
	;;
esac
exec "${REAL}" "$@"
STUB
	run env PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/install.sh"
	assert_ne "${RC}" "0" "install.sh exit status when it is killed"
	left="$(cd "$(installed_dir)" && echo plaintext.*)"
	case "${left}" in
	plaintext.*[!0-9]*.?????? | plaintext.*" "*) fail "what the killed run left: [${left}]" ;;
	plaintext.[0-9]*.??????) ;;
	*) fail "what the killed run left: [${left}]" ;;
	esac
	assert_eq "$(cat "$(installed_dir)/${left}")" "A=1" "the file the killed run left"
	assert_contains "$(cat .env)" "ENC[AES256_GCM,data:" "the working copy after the kill"

	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status of the next run"
	assert_contains "${OUT}" "${left}: an install.sh that was killed left it behind, with a secret in clear." "install.sh names what it removed"
	assert_eq "$(find "$(installed_dir)" -name 'plaintext.*')" "" "files left next to the installed copy"
	assert_eq "$(cat .env)" "A=1" "the working copy"
	assert_eq "$(git status --porcelain)" "" "git status"
}

# Something removes the new file right after install.sh made it (the
# sweep of a run on another host, which cannot see this process). The
# write then makes another file, with the umask's mode. It must not
# reach the working tree like that: the hardening fails here, and the
# working copy still has mode 0600.
test_install_does_not_move_a_file_of_the_umask_mode_into_the_working_tree() {
	new_repo origin
	printf 'A=1\n' >.env
	printf 'B=2\n' >run.secret
	chmod +x run.secret
	git add .env run.secret
	git commit -q -m "two secrets"
	cd ..

	umask 022
	fresh_clone origin clone
	printf '#!/usr/bin/env bash\necho "harden-permissions.sh: simulated failure" >&2\nexit 1\n' >"${TOOL}/harden-permissions.sh"
	stub ../fakebin mktemp <<'STUB'
case " $* " in
*"/plaintext."*)
	made="$("${REAL}" "$@")" || exit 1
	rm -f -- "${made}"
	printf '%s\n' "${made}"
	exit 0
	;;
esac
exec "${REAL}" "$@"
STUB
	run env PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status"
	assert_contains "${OUT}" "HARDENING OF FILE MODES FAILED" "install.sh report"
	assert_eq "$(cat .env run.secret)" "$(printf 'A=1\nB=2')" "working copies"
	assert_mode .env "600" "mode of .env"
	assert_mode run.secret "700" "mode of the executable secret"
	assert_eq "$(find "$(installed_dir)" -name 'plaintext.*')" "" "files left next to the installed copy"
}

# Only next to an installed copy: a directory without the file INSTALLED
# (a checkout of the tool, say) keeps its files, whatever their name and
# age. And a file that is no plaintext.* file stays next to the
# installed copy.
test_install_plaintext_sweep_leaves_other_directories_alone() {
	local gone
	load_lib
	(:) &
	gone=$!
	wait "${gone}"
	mkdir checkout installed
	printf 'installed=5.0.0\n' >installed/INSTALLED
	printf 'notes\n' >"checkout/plaintext.${gone}.NOTES1"
	printf 'notes\n' >checkout/plaintext.txt
	touch -t 202001010000 "checkout/plaintext.${gone}.NOTES1" checkout/plaintext.txt
	printf 'A=1\n' >"installed/plaintext.${gone}.DEAD01"
	printf 'x\n' >installed/lib.sh
	printf 'notes\n' >installed/plaintext.txt
	touch -t 202001010000 installed/lib.sh installed/plaintext.txt
	assert_eq "$(sgf_sweep_plaintext "${PWD}/checkout")" "" "what the sweep removed in a directory without INSTALLED"
	assert_eq "$(cd checkout && echo plaintext.*)" "plaintext.${gone}.NOTES1 plaintext.txt" "the files of that directory"
	assert_eq "$(sgf_sweep_plaintext "${PWD}/installed")" "${PWD}/installed/plaintext.${gone}.DEAD01" "what the sweep removed next to an installed copy"
	assert_eq "$(cd installed && echo *)" "INSTALLED lib.sh plaintext.txt" "the files next to the installed copy"
	assert_eq "$(sgf_sweep_plaintext "")" "" "what the sweep removed without a directory"
}
