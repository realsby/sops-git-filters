#!/usr/bin/env bash
# The pre-commit framework (or prek): the guard as a local hook, and this
# repository as a hook repository through .pre-commit-hooks.yaml.
# These tests are skipped when neither tool is on PATH. SGF_HOOK_RUNNER
# names the one to use; CI sets it, together with SGF_NO_SKIP=1.
# shellcheck disable=SC2154  # OUT/RC/TOOL/AGE_* come from tests/lib.sh

hook_runner() {
	if [[ -n "${SGF_HOOK_RUNNER:-}" ]]; then
		command -v "${SGF_HOOK_RUNNER}" 2>/dev/null || true
	else
		command -v pre-commit 2>/dev/null || command -v prek 2>/dev/null || true
	fi
}

# needs_git_of <hook runner> : skip the rest of the test where that hook
# framework cannot run with the git at hand. prek runs `git diff
# --no-relative` from 0.5.4 on, and git has that option from 2.28 on.
needs_git_of() {
	case "${1##*/}" in
	prek*) git_at_least 2.28 || skip "prek runs git diff --no-relative, which needs git 2.28 or later" ;;
	esac
}

precommit_repo() {
	new_repo repo
	cat >.pre-commit-config.yaml <<'YAML'
repos:
  - repo: local
    hooks:
      - id: sops-encryption-guard
        name: Verify SOPS-managed files are encrypted
        language: script
        entry: utilities/sops-git-filters/encryption-guard.sh
        pass_filenames: false
        always_run: true
        stages: [pre-commit, pre-merge-commit]
YAML
	git add .pre-commit-config.yaml
	git commit -q -m "hook configuration"
	"$1" install >/dev/null
	printf 'A=1\nB=2\n' >.env
	git add .env
	git commit -q -m "add .env"
}

# pre-commit stashes unstaged changes as a patch, runs the hooks, and
# applies the patch again. The clean filter compares with the INDEX so
# that this works for a secret with staged and unstaged edits.
test_precommit_stash_keeps_unstaged_edits_of_a_secret() {
	local runner
	runner="$(hook_runner)"
	[[ -n "${runner}" ]] || skip "pre-commit / prek not on PATH"
	needs_git_of "${runner}"
	precommit_repo "${runner}"

	printf 'A=staged\nB=2\n' >.env
	git add .env
	local staged
	staged="$(blob_id .env)"
	printf 'A=staged\nB=not staged yet\n' >.env

	run git commit -m "commit the staged part only"
	assert_eq "${RC}" "0" "git commit exit status"
	assert_eq "$(git rev-parse HEAD:.env)" "${staged}" "the committed blob is the staged one"
	assert_eq "$(cat .env)" $'A=staged\nB=not staged yet' "working copy keeps the unstaged edit"
	assert_eq "$(git status --porcelain)" " M .env" "git status"
}

# A clone where install.sh never ran has no filter. With the hooks wired,
# the guard is what stops a plaintext secret there.
test_precommit_guard_blocks_plaintext_in_a_clone_without_filters() {
	local runner
	runner="$(hook_runner)"
	[[ -n "${runner}" ]] || skip "pre-commit / prek not on PATH"
	needs_git_of "${runner}"
	precommit_repo "${runner}"
	cd ..

	fresh_clone repo clone
	"${runner}" install >/dev/null
	printf 'A=plaintext\nB=2\n' >.env
	git add .env
	run git commit -m "plaintext secret from a clone without filters"
	assert_ne "${RC}" "0" "git commit exit status"
	assert_contains "${OUT}" "COMMIT BLOCKED" "guard message"
}

# Git runs no pre-commit hook for a merge that needs no manual step. With
# the stage pre-merge-commit in the configuration and that hook type
# installed (README), the framework runs the guard before the merge
# commit: a branch that brings a plaintext secret into a clone without
# the filters stops there, and MERGE_HEAD stays (audit SEC-004).
test_precommit_guard_blocks_a_merge_in_a_clone_without_filters() {
	local runner head
	runner="$(hook_runner)"
	[[ -n "${runner}" ]] || skip "pre-commit / prek not on PATH"
	git_at_least 2.24 || skip "git $(git --version | awk '{print $3}') runs no pre-merge-commit hook (git 2.24 or later)"
	needs_git_of "${runner}"
	precommit_repo "${runner}"
	cd ..

	fresh_clone repo clone
	"${runner}" install -t pre-commit -t pre-merge-commit >/dev/null
	# Committed where the guard did not run.
	git checkout -q -b plaintext
	printf 'A=plaintext\nB=2\n' >.env
	git add .env
	git commit -q --no-verify -m "plaintext secret"
	git checkout -q main
	echo notes >NOTES.txt
	git add NOTES.txt
	git commit -q -m "notes"
	head="$(git rev-parse HEAD)"

	run git merge --no-edit plaintext
	assert_ne "${RC}" "0" "git merge exit status"
	assert_contains "${OUT}" "COMMIT BLOCKED" "guard message"
	assert_eq "$(git rev-parse HEAD)" "${head}" "HEAD after the blocked merge"
	git rev-parse -q --verify MERGE_HEAD >/dev/null || fail "MERGE_HEAD is gone after the blocked merge"
}

# The manifest has the keys and values the hook framework expects. A
# typo there (a missing key, an unknown stage) would otherwise first
# show to a user of installation option C.
test_precommit_manifest_is_valid() {
	local runner
	runner="$(hook_runner)"
	[[ -n "${runner}" ]] || skip "pre-commit / prek not on PATH"
	run "${runner}" validate-manifest "${SGF_TOOL_DIR}/.pre-commit-hooks.yaml"
	assert_eq "${RC}" "0" "validate-manifest exit status"
}

# hook_repository <dir> : a repository that holds the manifest and the
# scripts of the checkout under test in one commit, as this repository
# holds them at a release tag. Prints that commit.
hook_repository() {
	git_init "$1"
	cp "${SGF_TOOL_DIR}/.pre-commit-hooks.yaml" "${SGF_TOOL_DIR}"/*.sh "$1/"
	(
		cd "$1" || exit 1
		git add .pre-commit-hooks.yaml ./*.sh
		# Where the file system keeps no execute bit (Windows), as git
		# holds the scripts here.
		git update-index --chmod=+x -- ./*.sh
		git commit -q -m "hooks"
	)
	git -C "$1" rev-parse HEAD
}

# Installation option C of the README: the guard only, from this
# repository as a hook repository, in a repository without the filters.
# The framework clones the repository and runs the guard from the
# manifest's entry. The configuration names both hooks, as the
# manifest's own example does: a hook id that the manifest lacks stops
# every commit.
test_precommit_guard_from_the_manifest_of_a_hook_repository() {
	local runner rev url
	runner="$(hook_runner)"
	[[ -n "${runner}" ]] || skip "pre-commit / prek not on PATH"
	needs_git_of "${runner}"
	rev="$(hook_repository hooks)"
	case "${OSTYPE:-}" in
	msys* | cygwin*) url="file:///$(cygpath -m "${PWD}/hooks")" ;;
	*) url="file://${PWD}/hooks" ;;
	esac

	git_init repo
	cd repo || exit 1
	write_sops_yaml
	printf '.env filter=sops diff=sops\n' >.gitattributes
	cat >.pre-commit-config.yaml <<YAML
repos:
  - repo: ${url}
    rev: ${rev}
    hooks:
      - id: sops-encryption-guard
      - id: sops-file-permissions
YAML
	git add .sops.yaml .gitattributes .pre-commit-config.yaml
	git commit -q -m "hook configuration"
	"${runner}" install >/dev/null

	printf 'A=plaintext\n' >.env
	git add .env
	run git commit -m "plaintext secret"
	assert_ne "${RC}" "0" "git commit exit status (plaintext)"
	assert_contains "${OUT}" "COMMIT BLOCKED" "guard message"
	assert_eq "$(git rev-list --count HEAD)" "1" "commits"

	# Encrypted as the clean filter stores it.
	printf 'A=1\n' | sops encrypt --input-type binary --output-type json --filename-override any.env >.env
	git add .env
	run git commit -m "encrypted secret"
	assert_eq "${RC}" "0" "git commit exit status (encrypted)"
	assert_contains "$(git cat-file blob HEAD:.env)" '"data": "ENC[AES256_GCM,' "committed blob"
}

# The stage pre-merge-commit comes from the manifest: this repository as
# a hook repository (installation option C), a configuration that names
# the guard without stages of its own, and a plain `install` with
# default_install_hook_types. A merge that brings a plaintext secret into
# a clone without the filters stops before its commit (audit SEC-004).
test_precommit_guard_from_the_manifest_blocks_a_merge() {
	local runner rev url head
	runner="$(hook_runner)"
	[[ -n "${runner}" ]] || skip "pre-commit / prek not on PATH"
	git_at_least 2.24 || skip "git $(git --version | awk '{print $3}') runs no pre-merge-commit hook (git 2.24 or later)"
	needs_git_of "${runner}"
	rev="$(hook_repository hooks)"
	case "${OSTYPE:-}" in
	msys* | cygwin*) url="file:///$(cygpath -m "${PWD}/hooks")" ;;
	*) url="file://${PWD}/hooks" ;;
	esac

	git_init repo
	cd repo || exit 1
	write_sops_yaml
	printf '.env filter=sops diff=sops\n' >.gitattributes
	cat >.pre-commit-config.yaml <<YAML
default_install_hook_types: [pre-commit, pre-merge-commit]
repos:
  - repo: ${url}
    rev: ${rev}
    hooks:
      - id: sops-encryption-guard
YAML
	git add .sops.yaml .gitattributes .pre-commit-config.yaml
	git commit -q -m "hook configuration"
	"${runner}" install >/dev/null
	[[ -f .git/hooks/pre-merge-commit ]] || fail "no pre-merge-commit hook installed"

	# Committed where the guard did not run.
	git checkout -q -b plaintext
	printf 'A=plaintext\n' >.env
	git add .env
	git commit -q --no-verify -m "plaintext secret"
	git checkout -q main
	echo notes >NOTES.txt
	git add NOTES.txt
	git commit -q -m "notes"
	head="$(git rev-parse HEAD)"

	run git merge --no-edit plaintext
	assert_ne "${RC}" "0" "git merge exit status"
	assert_contains "${OUT}" "COMMIT BLOCKED" "guard message"
	assert_eq "$(git rev-parse HEAD)" "${head}" "HEAD after the blocked merge"
	git rev-parse -q --verify MERGE_HEAD >/dev/null || fail "MERGE_HEAD is gone after the blocked merge"
}
