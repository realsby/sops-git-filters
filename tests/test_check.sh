#!/usr/bin/env bash
# check.sh: is a clone set up right? And the same attribute lines in
# install.sh and preflight.sh, and the arguments install.sh refuses.
# shellcheck disable=SC2154  # OUT/RC/TOOL/AGE_* come from tests/lib.sh

# state_of_clone : what check.sh must leave as it was: the git config,
# the index, the installed copy and the hooks, by content and mode
state_of_clone() {
	local dir file
	git config --list --show-origin
	for dir in "$(installed_dir)" "$(git rev-parse --git-path hooks)" \
		"$(git config --type=path --get core.hooksPath || true)"; do
		[[ -n "${dir}" ]] || continue
		[[ -d "${dir}" ]] || continue
		for file in "${dir}"/* "$(git rev-parse --git-path index)"; do
			[[ -f "${file}" ]] || continue
			printf '%s %s %s\n' "${file}" "$(mode_of "${file}")" "$(git hash-object --stdin <"${file}")"
		done
	done
}

# check_clone [argument...] : run check.sh (OUT, RC), and fail the test
# when it changed what state_of_clone shows
check_clone() {
	local before
	before="$(state_of_clone)"
	run "${TOOL}/check.sh" "$@"
	assert_eq "$(state_of_clone)" "${before}" "what check.sh must leave as it was"
}

# set_checkout_version <X.Y.Z> : rewrite the version line of the checkout
set_checkout_version() {
	awk -v v="$1" '/^SGF_VERSION=/ { print "SGF_VERSION=\"" v "\""; next } { print }' "${TOOL}/lib.sh" >../lib.new
	cat ../lib.new >"${TOOL}/lib.sh"
}

# The version of the tool under test
tool_version() {
	sed -n 's/^SGF_VERSION="\(.*\)"$/\1/p' "${TOOL}/lib.sh"
}

# ── A clone that is set up right, and one that is not set up ────
test_check_a_clone_set_up_by_install() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"

	check_clone
	assert_eq "${RC}" "0" "check.sh exit status"
	local name
	for name in sops settings copy hooks attributes services; do
		assert_contains "${OUT}" "ok    ${name}" "check ${name}"
	done
	assert_contains "${OUT}" "installed=$(tool_version) checkout=$(tool_version)" "both versions"
	assert_eq "$(printf '%s\n' "${OUT}" | tail -1)" "result: ok" "the last line"

	# From a subdirectory, and from a linked worktree, which has the tool
	# too in this layout and shares the installed copy.
	mkdir sub
	(cd sub && "../${TOOL}/check.sh" >/dev/null) || fail "check.sh from a subdirectory"
	git worktree add ../linked -b side >/dev/null
	cd ../linked || exit 1
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status in a linked worktree"
}

test_check_a_clone_where_install_never_ran() {
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	cd .. || exit 1
	fresh_clone origin clone

	check_clone
	assert_eq "${RC}" "1" "check.sh exit status"
	assert_contains "${OUT}" "ok    sops" "sops"
	assert_contains "${OUT}" "FAIL  settings" "settings"
	assert_contains "${OUT}" "filter.sops.clean is not set" "settings"
	assert_contains "${OUT}" "FAIL  copy" "copy"
	assert_contains "${OUT}" "installed=none checkout=$(tool_version)" "versions"
	assert_contains "${OUT}" "FAIL  hooks" "hooks"
	assert_contains "${OUT}" "missing: post-checkout post-merge post-rewrite post-applypatch post-commit" "hooks"
	assert_eq "$(printf '%s\n' "${OUT}" | tail -1)" "result: fail settings copy hooks services" "the last line"
	[[ ! -e "$(installed_dir)" ]] || fail "check.sh created the installed copy"
	assert_eq "$(head -c 1 .env)" "{" "the working copy is still ciphertext"

	"${TOOL}/install.sh" >/dev/null
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status after install.sh"
}

# ── The installed copy ────
# The line the installed copy prints compares versions only. check.sh
# compares the content, and names both versions.
test_check_a_copy_behind_by_version() {
	new_repo repo
	local installed
	installed="$(tool_version)"
	set_checkout_version 99.0.0

	check_clone
	assert_eq "${RC}" "1" "check.sh exit status"
	assert_contains "${OUT}" "FAIL  copy        installed=${installed} checkout=99.0.0" "copy"
	assert_contains "${OUT}" "lib.sh differs from the checkout" "copy"
	assert_contains "${OUT}" "Run install.sh from this checkout" "what to do"
	assert_eq "$(printf '%s\n' "${OUT}" | tail -1)" "result: fail copy" "the last line"

	"${TOOL}/install.sh" >/dev/null
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status after install.sh"
	assert_contains "${OUT}" "installed=99.0.0 checkout=99.0.0" "versions after install.sh"

	# A checkout older than the copy (a branch from before the update):
	# install.sh there would go back.
	set_checkout_version 1.0.0
	check_clone
	assert_eq "${RC}" "1" "check.sh exit status with an older checkout"
	assert_contains "${OUT}" "installed=99.0.0 checkout=1.0.0" "versions"
	assert_contains "${OUT}" "This checkout is OLDER than the installed copy" "what to do"
}

test_check_the_same_version_with_other_content() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	printf '\n# an edit of the vendored copy\n' >>"${TOOL}/smudge-filter.sh"

	# The installed copy has nothing to say: the versions are the same.
	printf 'A=2\n' >.env
	run git add .env
	assert_not_contains "${OUT}" "install.sh" "git add with the same version"

	check_clone
	assert_eq "${RC}" "1" "check.sh exit status"
	assert_contains "${OUT}" "FAIL  copy        installed=$(tool_version) checkout=$(tool_version)" "copy"
	assert_contains "${OUT}" "smudge-filter.sh differs from the checkout" "copy"
	assert_not_contains "${OUT}" "clean-filter.sh differs" "copy"

	"${TOOL}/install.sh" >/dev/null
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status after install.sh"

	# The same scripts in another checkout of the tool (a second clone):
	# git runs them, but INSTALLED names the first one. A warning.
	cp -R "${TOOL}" ../other-checkout
	run ../other-checkout/check.sh
	assert_eq "${RC}" "0" "check.sh exit status from another checkout with the same scripts"
	assert_contains "${OUT}" "warn  copy        installed=$(tool_version) checkout=$(tool_version): git runs the scripts of this checkout, but INSTALLED records another checkout" "copy"

	# Scripts that others can change see the plaintext.
	if file_modes_work; then
		chmod g+w "$(installed_dir)/clean-filter.sh"
		check_clone
		assert_eq "${RC}" "1" "check.sh exit status with a script others can write"
		assert_contains "${OUT}" "but others can change them" "copy"
		assert_contains "${OUT}" "others can change the scripts git runs, which see the plaintext: /clean-filter.sh" "copy"
		chmod g-w "$(installed_dir)/clean-filter.sh"
	fi
}

# ── The settings git uses ────
test_check_the_settings_git_uses() {
	new_repo repo
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status"

	# From another config file, for this run only: git uses it all the same.
	run env_with_config filter.sops.clean cat "${TOOL}/check.sh"
	assert_eq "${RC}" "1" "check.sh exit status with filter.sops.clean from the environment"
	assert_contains "${OUT}" "filter.sops.clean is 'cat' (command line:), install.sh writes '${INSTALLED_CMD_PREFIX}/clean-filter.sh %f'" "settings"
	run env_with_config filter.sops.process cat "${TOOL}/check.sh"
	assert_eq "${RC}" "1" "check.sh exit status with filter.sops.process"
	assert_contains "${OUT}" "filter.sops.process is set" "settings"

	git config --local filter.sops.required false
	check_clone
	assert_eq "${RC}" "1" "check.sh exit status with filter.sops.required=false"
	assert_contains "${OUT}" "filter.sops.required is 'false' (file:.git/config), install.sh writes 'true'" "settings"
	"${TOOL}/install.sh" >/dev/null

	# The storage format is part of the smudge command.
	printf 'SOPS_STORE_FORMAT=dotenv\n' >.sops-filter.conf
	check_clone
	assert_eq "${RC}" "1" "check.sh exit status after a change of the storage format"
	assert_contains "${OUT}" "smudge-filter.sh dotenv %f'" "settings"
	printf 'SOPS_STORE_FORMAT=yaml\n' >.sops-filter.conf
	check_clone
	assert_eq "${RC}" "1" "check.sh exit status with an invalid storage format"
	assert_contains "${OUT}" "invalid SOPS_STORE_FORMAT 'yaml'" "settings"
}

test_check_sops_too_old() {
	new_repo repo
	stub ../fakebin sops <<'STUB'
case " $* " in
*" --version "*) echo "sops ${FAKE_SOPS_VERSION}"; exit 0 ;;
esac
exec "${REAL}" "$@"
STUB
	run env PATH="${PWD}/../fakebin:${PATH}" FAKE_SOPS_VERSION=3.12.2 "${TOOL}/check.sh"
	assert_eq "${RC}" "1" "check.sh exit status with sops 3.12.2"
	assert_contains "${OUT}" "FAIL  sops        sops 3.12.2 is too old: 3.13.0 or newer is needed" "sops"
	assert_eq "$(printf '%s\n' "${OUT}" | tail -1)" "result: fail sops" "the last line"
	run env PATH="${PWD}/../fakebin:${PATH}" FAKE_SOPS_VERSION=3.13.0 "${TOOL}/check.sh"
	assert_eq "${RC}" "0" "check.sh exit status with sops 3.13.0"
}

# ── The hooks ────
test_check_the_hooks() {
	new_repo repo
	local hooks
	hooks="$(git rev-parse --git-path hooks)"

	rm "${hooks}/post-merge"
	check_clone
	assert_eq "${RC}" "1" "check.sh exit status without post-merge"
	assert_contains "${OUT}" "FAIL  hooks" "hooks"
	assert_contains "${OUT}" "missing: post-merge" "hooks"
	assert_eq "$(printf '%s\n' "${OUT}" | tail -1)" "result: fail hooks" "the last line"
	"${TOOL}/install.sh" >/dev/null
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status after install.sh"

	# A hook of v2.1.x ran harden-permissions.sh of the working tree.
	# shellcheck disable=SC2016  # $root belongs to the hook
	hook_of_2_1 post-commit 'HARDEN="$root"/'"'${TOOL}/harden-permissions.sh'" >"${hooks}/post-commit"
	check_clone
	assert_eq "${RC}" "1" "check.sh exit status with a hook of v2.1.x"
	assert_contains "${OUT}" "do not run the installed copy (an earlier release, or changed by hand): post-commit" "hooks"
	"${TOOL}/install.sh" >/dev/null

	# A hook install.sh wrote, with its call commented out: its
	# assignments still name the installed copy, but it runs nothing.
	awk '/^"/ { $0 = "# " $0 } { print }' "${hooks}/post-merge" >../post-merge
	cat ../post-merge >"${hooks}/post-merge"
	# shellcheck disable=SC2016  # the text of the hook
	assert_contains "$(cat "${hooks}/post-merge")" '# "${HARDEN}" --root' "test fixture: the call is a comment"
	check_clone
	assert_eq "${RC}" "1" "check.sh exit status with the call of a hook commented out"
	assert_contains "${OUT}" "do not run the installed copy (an earlier release, or changed by hand): post-merge" "hooks"
	rm "${hooks}/post-merge"
	"${TOOL}/install.sh" >/dev/null

	# A hook of another tool: install.sh leaves it alone and prints the
	# line to add. A warning, not a failure, until the line is in it.
	printf '#!/bin/sh\necho another tool\n' >"${hooks}/post-rewrite"
	chmod +x "${hooks}/post-rewrite"
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status with a hook of another tool"
	assert_contains "${OUT}" "warn  hooks" "hooks"
	assert_contains "${OUT}" "hooks of another tool (or symlinks, or not files) that do not run the installed harden-permissions.sh, or are not executable: post-rewrite" "hooks"
	assert_eq "$(printf '%s\n' "${OUT}" | tail -1)" "result: warn hooks" "the last line"
	# shellcheck disable=SC2016  # the line install.sh prints
	printf '"$(git rev-parse --git-common-dir)"/sops-git-filters/harden-permissions.sh --quiet || true\n' >>"${hooks}/post-rewrite"
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status once the hook has the line"
	assert_contains "${OUT}" "ok    hooks" "hooks"
	# Not in a comment.
	# shellcheck disable=SC2016  # the line install.sh prints
	printf '#!/bin/sh\n# "$(git rev-parse --git-common-dir)"/sops-git-filters/harden-permissions.sh\n' >"${hooks}/post-rewrite"
	check_clone
	assert_contains "${OUT}" "warn  hooks" "hooks with the line in a comment"

	# A hook of another tool with the line, but not executable, and a
	# symlink that leads nowhere: install.sh leaves both alone, so they
	# are warnings, not failures it could never clear.
	if file_modes_work; then
		# shellcheck disable=SC2016  # the line install.sh prints
		printf '#!/bin/sh\n"$(git rev-parse --git-common-dir)"/sops-git-filters/harden-permissions.sh --quiet || true\n' >"${hooks}/post-rewrite"
		chmod -x "${hooks}/post-rewrite"
		check_clone
		assert_eq "${RC}" "0" "check.sh exit status with a hook of another tool that is not executable"
		assert_contains "${OUT}" "warn  hooks" "hooks"
	fi
	if symlinks_work; then
		rm -f "${hooks}/post-rewrite"
		ln -s "${PWD}/../nowhere" "${hooks}/post-rewrite"
		check_clone
		assert_eq "${RC}" "0" "check.sh exit status with a symlink that leads nowhere"
		assert_contains "${OUT}" "hooks of another tool (or symlinks, or not files) that do not run the installed harden-permissions.sh, or are not executable: post-rewrite" "hooks"
	fi

	# Git does not run a hook that is not executable.
	rm -f "${hooks}/post-rewrite"
	"${TOOL}/install.sh" >/dev/null
	if file_modes_work; then
		chmod -x "${hooks}/post-checkout"
		check_clone
		assert_eq "${RC}" "1" "check.sh exit status with a hook that is not executable"
		assert_contains "${OUT}" "not executable, so git does not run them: post-checkout" "hooks"
	fi

	# Hooks the user does not want.
	run env SOPS_FILTER_INSTALL_HOOKS=0 "${TOOL}/check.sh"
	assert_contains "${OUT}" "ok    hooks       not checked: SOPS_FILTER_INSTALL_HOOKS=0" "hooks"
}

# A hooks directory other repositories use: install.sh writes nothing
# there, so a hook that is missing there is a warning.
test_check_hooks_in_a_shared_directory() {
	shared_hooks_home
	new_repo repo
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status"
	assert_contains "${OUT}" "warn  hooks       git runs the hooks from " "hooks"
	assert_contains "${OUT}" "which is not this repository's own" "hooks"
	assert_contains "${OUT}" "missing: post-checkout post-merge post-rewrite post-applypatch post-commit" "hooks"
	assert_eq "$(printf '%s\n' "${OUT}" | tail -1)" "result: warn hooks" "the last line"

	# The hooks install.sh writes, copied there by hand: install.sh takes
	# them out of a shared directory, so they are no answer.
	local name
	for name in post-checkout post-merge post-rewrite post-applypatch post-commit; do
		# shellcheck disable=SC2016  # expanded by the inner bash
		bash -c '. "$1/lib.sh" && sgf_hook_text "$2"' _ "${TOOL}" "${name}" >"${SHARED}/${name}"
		chmod +x "${SHARED}/${name}"
	done
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status"
	assert_contains "${OUT}" "written by install.sh, which removes them from a directory other repositories use: post-checkout" "hooks"

	for name in post-checkout post-merge post-rewrite post-applypatch post-commit; do
		# shellcheck disable=SC2016  # the line install.sh prints
		printf '#!/bin/sh\nh="$(git rev-parse --git-common-dir 2>/dev/null)/sops-git-filters/harden-permissions.sh"; [ -x "$h" ] && "$h" --quiet || true\n' >"${SHARED}/${name}"
		chmod +x "${SHARED}/${name}"
	done
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status"
	assert_contains "${OUT}" "ok    hooks" "hooks with the line install.sh prints"
}

# ── Attribute lines that no commit carries (audit SEC-008) ────
# ".env -filter" left in .git/info/attributes: git add stages the
# plaintext. The guard blocks the commit; install.sh said that no file was
# managed yet, and preflight.sh that there was nothing to check.
test_check_install_and_preflight_name_local_attribute_lines() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	local info
	info="$(git rev-parse --git-path info/attributes)"
	mkdir -p "$(dirname "${info}")"
	printf '# debugging\n.env -filter\n' >>"${info}"
	printf 'A=hunter2\n' >.env

	check_clone
	assert_eq "${RC}" "1" "check.sh exit status"
	assert_contains "${OUT}" "FAIL  attributes" "attributes"
	assert_contains "${OUT}" "info/attributes:2: .env -filter" "check.sh names the file and the line"
	assert_eq "$(printf '%s\n' "${OUT}" | tail -1)" "result: fail attributes" "the last line"

	run "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status"
	assert_contains "${OUT}" "ATTRIBUTE LINES THAT NO COMMIT CARRIES" "install.sh"
	assert_contains "${OUT}" "info/attributes:2: .env -filter" "install.sh names the file and the line"
	assert_not_contains "${OUT}" "no tracked files carry" "install.sh"
	assert_not_contains "${OUT}" "hunter2" "install.sh output"

	run "${TOOL}/preflight.sh" --quiet
	assert_eq "${RC}" "0" "preflight.sh exit status"
	assert_contains "${OUT}" "info/attributes:2: .env -filter" "preflight.sh names the file and the line"
	assert_not_contains "${OUT}" "hunter2" "preflight.sh output"

	# attr.tree makes git add read the attributes of a tree: a warning.
	git config attr.tree HEAD
	check_clone
	assert_contains "${OUT}" "attr.tree is set: git add takes the attributes from that tree" "attributes"
	git config --unset attr.tree

	# The line gone: all three are content again.
	: >"${info}"
	git checkout -q -- .env
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status without the line"
	run "${TOOL}/preflight.sh" --quiet
	assert_eq "${OUT}" "" "preflight.sh --quiet output without the line"
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status without the line"
}

# A check that could not finish has no answer: exit status 2, not 1,
# which says that the clone is set up wrong (unless another check failed).
test_check_attributes_it_cannot_read() {
	new_repo repo
	local info
	info="$(git rev-parse --git-path info/attributes)"
	mkdir -p "$(dirname "${info}")"
	printf '*.bin binary\n' >"${info}"
	# git cannot read the .gitattributes of the index, which the check
	# needs for the macros it defines.
	stub ../fakebin git <<'STUB'
case " $* " in
*" cat-file blob "*)
	echo "fatal: simulated failure" >&2
	exit 128
	;;
esac
exec "${REAL}" "$@"
STUB
	run env PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/check.sh"
	assert_eq "${RC}" "2" "check.sh exit status when the attributes cannot be read"
	assert_contains "${OUT}" "error attributes  could not finish" "attributes"
	assert_eq "$(printf '%s\n' "${OUT}" | tail -1)" "result: error attributes" "the last line"

	# With a check that failed, the answer is that one.
	git config --local filter.sops.required false
	run env PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/check.sh"
	assert_eq "${RC}" "1" "check.sh exit status with a failed check besides"
	assert_eq "$(printf '%s\n' "${OUT}" | tail -1)" "result: fail settings" "the last line"
}

# ── The list of key services ────
# check.sh names the values git reads for sops-git-filters.allow and
# where each comes from. A clone without a list is not set up; "any",
# which switches the list off, is a warning.
test_check_the_list_of_key_services() {
	local key=sops-git-filters.allow
	new_repo repo
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status with the list of install.sh"
	assert_contains "${OUT}" "ok    services    sops may contact no key service (${key}): age and PGP keys need none"$'\n'"                  none  (file:.git/config)"$'\n' "services, with the list of install.sh"

	# A value of the clone, and one from another place.
	git config --local --add "${key}" "kms arn:aws:kms:eu-central-1:111111111111:*"
	run env_with_config "${key}" "hc_vault https://vault.example.invalid:8200" "${TOOL}/check.sh"
	assert_eq "${RC}" "0" "check.sh exit status with two key services"
	assert_contains "${OUT}" "ok    services    sops may contact only the key services these values allow (${key})" "services"
	assert_contains "${OUT}" "                  kms arn:aws:kms:eu-central-1:111111111111:*  (file:.git/config)"$'\n' "the value of the clone"
	assert_contains "${OUT}" "                  hc_vault https://vault.example.invalid:8200  (command line:)"$'\n' "the value given for the run"
	assert_eq "$(printf '%s\n' "${OUT}" | tail -1)" "result: ok" "the last line"

	# "any": the list is off.
	git config --local --add "${key}" any
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status with any"
	assert_contains "${OUT}" "warn  services    the list of key services is off (${key} holds \"any\")" "services, with any"
	assert_contains "${OUT}" "                  any  (file:.git/config)"$'\n' "the value"
	assert_eq "$(printf '%s\n' "${OUT}" | tail -1)" "result: warn services" "the last line"

	# No list: install.sh has to run, and writes one.
	git config --local --unset-all "${key}"
	check_clone
	assert_eq "${RC}" "1" "check.sh exit status without a list"
	assert_contains "${OUT}" "FAIL  services    no list of key services is set (${key})" "services, without a list"
	assert_eq "$(printf '%s\n' "${OUT}" | tail -1)" "result: fail services" "the last line"
	"${TOOL}/install.sh" >/dev/null
	check_clone
	assert_eq "${RC}" "0" "check.sh exit status after install.sh"
	assert_contains "${OUT}" "ok    services" "services, after install.sh"
}

# ── Arguments ────
# install.sh read no argument at all, so `install.sh --check` on a tag
# without check.sh set the clone up instead.
test_check_install_refuses_an_unknown_argument() {
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	cd .. || exit 1
	fresh_clone origin clone

	local before
	before="$(state_of_clone)"
	run "${TOOL}/install.sh" --check
	assert_eq "${RC}" "1" "install.sh exit status with an unknown argument"
	assert_contains "${OUT}" "install.sh: unknown argument: --check" "install.sh message"
	assert_contains "${OUT}" "Usage: install.sh" "install.sh usage"
	assert_eq "$(state_of_clone)" "${before}" "what install.sh must leave as it was"
	run git config --get filter.sops.required
	assert_eq "${RC}" "1" "filter.sops.required after a refused argument"

	run "${TOOL}/install.sh" --help
	assert_eq "${RC}" "0" "install.sh --help exit status"
	assert_contains "${OUT}" "Usage: install.sh" "install.sh --help"
	assert_eq "$(state_of_clone)" "${before}" "what install.sh --help must leave as it was"

	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status without an argument"

	# In a clone that is set up, the first thing install.sh writes is
	# filter.sops.required: not even that, with an unknown argument.
	git config --local --unset filter.sops.required
	before="$(state_of_clone)"
	run "${TOOL}/install.sh" --check
	assert_eq "${RC}" "1" "install.sh exit status with an unknown argument in a clone that is set up"
	assert_eq "$(state_of_clone)" "${before}" "what install.sh must leave as it was"
}

test_check_refuses_an_unknown_argument_and_needs_a_repository() {
	new_repo repo
	check_clone --quiet
	assert_eq "${RC}" "2" "check.sh exit status with an unknown argument"
	assert_contains "${OUT}" "check.sh: unknown argument: --quiet" "check.sh message"
	check_clone --help
	assert_eq "${RC}" "0" "check.sh --help exit status"
	assert_contains "${OUT}" "Usage: check.sh" "check.sh --help"

	# A git command that fails where none should: exit status 2, "could
	# not check", not 1, which would say that the clone is set up wrong.
	stub ../fakebin git <<'STUB'
case " $* " in
*" --git-path hooks "*)
	echo "fatal: simulated failure" >&2
	exit 128
	;;
esac
exec "${REAL}" "$@"
STUB
	run env PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/check.sh"
	assert_eq "${RC}" "2" "check.sh exit status after an unexpected error"
	assert_contains "${OUT}" "check.sh: the check stopped at an unexpected error" "check.sh message"

	mkdir ../not-a-repo
	cd ../not-a-repo || exit 1
	run "../repo/${TOOL}/check.sh"
	assert_eq "${RC}" "2" "check.sh exit status outside a repository"
	assert_contains "${OUT}" "not inside a git repository" "check.sh message"
}
