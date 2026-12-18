#!/usr/bin/env bash

# ╔══════════════════════════════════════════════════════════════════╗
# ║  Is this clone set up right? Ask, and change nothing.            ║
# ║                                                                  ║
# ║  After an update of the tool, git keeps running the copy that    ║
# ║  install.sh put under the git directory, until install.sh runs   ║
# ║  again in that clone. The copy says so in one line on stderr,    ║
# ║  which fails nothing. This script compares the clone with what   ║
# ║  install.sh of this checkout sets up, and its exit status says   ║
# ║  whether they agree: for a setup task, a CI step or an           ║
# ║  assistant that has to know.                                     ║
# ║                                                                  ║
# ║  It only reads. No git setting, installed file or hook is        ║
# ║  written, and sops is asked for its version only. Run it from    ║
# ║  anywhere inside the repository, like install.sh.                ║
# ║                                                                  ║
# ║  The checks:                                                     ║
# ║    sops        on PATH, and as new as install.sh needs           ║
# ║    settings    the filter, diff and merge settings git uses are  ║
# ║                the ones install.sh writes, and no                ║
# ║                filter.sops.process is set                        ║
# ║    copy        the scripts git runs, under <git common           ║
# ║                dir>/sops-git-filters/, are those of this         ║
# ║                checkout, byte for byte                           ║
# ║    hooks       the five permission hooks run the installed       ║
# ║                harden-permissions.sh                             ║
# ║    attributes  no attribute file that no commit carries can      ║
# ║                change the filter attribute of a path             ║
# ║                                                                  ║
# ║  Left to the other scripts: decryption (preflight.sh), the blobs ║
# ║  in the index (encryption-guard.sh), file modes                  ║
# ║  (harden-permissions.sh).                                        ║
# ║                                                                  ║
# ║  Output, on stdout: one line per check, which starts with ok,    ║
# ║  warn or FAIL and the name of the check, with what to do on the  ║
# ║  lines under it. A warning is something install.sh does not      ║
# ║  change either (a hook of another tool, a shared hooks           ║
# ║  directory). The last line is for a program:                     ║
# ║    result: ok                                                    ║
# ║    result: warn <check>...                                       ║
# ║    result: fail <check>...                                       ║
# ║                                                                  ║
# ║  Usage:                                                          ║
# ║    check.sh [--help]                                             ║
# ║                                                                  ║
# ║  Exit status:                                                    ║
# ║    0  set up right (with or without warnings)                    ║
# ║    1  at least one check failed; the lines under it say what to  ║
# ║       do (usually: run install.sh)                               ║
# ║    2  the check could not run (not a repository, an unknown      ║
# ║       argument, lib.sh missing, an unexpected error)             ║
# ╚══════════════════════════════════════════════════════════════════╝

set -euo pipefail
# Whatever stops this script unexpectedly (errexit) ends it with exit
# status 2, "could not check", never with 1, which says that the clone is
# not set up right. Before the last lines, it exits on purpose with 0 or
# 2 only.
CHECK_DONE=0
# shellcheck disable=SC2329  # run by the trap below
on_exit() {
	local status=$?
	if [[ "${CHECK_DONE}" -eq 0 && "${status}" -ne 0 && "${status}" -ne 2 ]]; then
		echo "check.sh: the check stopped at an unexpected error (exit status ${status})." >&2
		exit 2
	fi
}
trap on_exit EXIT

# Byte-wise pattern matching, whatever the caller's locale is.
export LC_ALL=C

# Physical paths (pwd -P), as in install.sh: the record of where the
# checkout is (INSTALLED) is compared with the one install.sh writes.
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
if [[ ! -r "${SCRIPT_DIR}/lib.sh" ]]; then
	echo "check.sh: lib.sh is missing next to check.sh (${SCRIPT_DIR}). Update or re-copy sops-git-filters." >&2
	exit 2
fi
# shellcheck source=lib.sh
. "${SCRIPT_DIR}/lib.sh"

usage() {
	echo "Usage: check.sh [--help]"
	echo "Says whether the git repository you are in is set up as install.sh next to"
	echo "this script sets it up. Changes nothing. Exit status 0: yes, 1: no, 2: could not check."
}
while [[ $# -gt 0 ]]; do
	case "$1" in
	--help | -h)
		usage
		exit 0
		;;
	*)
		echo "check.sh: unknown argument: $1" >&2
		usage >&2
		exit 2
		;;
	esac
done

# ── The repository to check: the one install.sh would set up ────
TARGET_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || {
	echo "check.sh: not inside a git repository. cd into the repository to check." >&2
	exit 2
}
TARGET_ROOT="$(CDPATH='' cd -- "${TARGET_ROOT}" && pwd -P)"
if [[ "${TARGET_ROOT}" == "${SCRIPT_DIR}" ]]; then
	SUPERPROJECT="$(git rev-parse --show-superproject-working-tree 2>/dev/null || true)"
	if [[ -z "${SUPERPROJECT}" ]]; then
		echo "check.sh: you are inside the sops-git-filters checkout itself. cd into the" >&2
		echo "repository to check and run: ${SCRIPT_DIR}/check.sh" >&2
		exit 2
	fi
	TARGET_ROOT="$(CDPATH='' cd -- "${SUPERPROJECT}" && pwd -P)"
fi
GIT_COMMON_P="$(CDPATH='' cd -- "${TARGET_ROOT}" && CDPATH='' cd -- "$(git rev-parse --git-common-dir)" && pwd -P)"
GIT_DIR_P="$(CDPATH='' cd -- "$(git -C "${TARGET_ROOT}" rev-parse --absolute-git-dir)" && pwd -P)"
INSTALL_DIR="${GIT_COMMON_P}/sops-git-filters"

# ── Output ────
# report <ok|warn|FAIL> <check> <text> [<line under it>...]
FAILED=""
WARNED=""
report() {
	local status="$1" name="$2" text="$3" line
	shift 3
	printf '%-5s %-11s %s\n' "${status}" "${name}" "${text}"
	for line in "$@"; do
		printf '%18s%s\n' "" "${line}"
	done
	case "${status}" in
	FAIL) FAILED="${FAILED} ${name}" ;;
	warn) WARNED="${WARNED} ${name}" ;;
	esac
}

# lines_of <text> : its lines, in LINES
LINES=()
lines_of() {
	local line
	LINES=()
	while IFS= read -r line; do
		LINES+=("${line}")
	done <<<"$1"
}

# ── sops ────
if ! command -v sops >/dev/null 2>&1; then
	report FAIL sops "sops is not on PATH" \
		"Install sops ${SGF_MIN_SOPS_VERSION} or newer (README, \"Requirements\")."
else
	SOPS_VERSION="$(sgf_sops_version)"
	if [[ -z "${SOPS_VERSION}" ]]; then
		report FAIL sops "cannot read the version of $(command -v sops) ('sops --version')"
	elif ! sgf_version_ge "${SOPS_VERSION}" "${SGF_MIN_SOPS_VERSION}"; then
		report FAIL sops "sops ${SOPS_VERSION} is too old: ${SGF_MIN_SOPS_VERSION} or newer is needed" \
			"Update sops (README, \"Requirements\")."
	else
		report ok sops "sops ${SOPS_VERSION} (${SGF_MIN_SOPS_VERSION} or newer is needed)"
	fi
fi

# ── settings ────
# The values git uses, from whatever config file: what decides is what git
# runs, not what .git/config holds.
# setting_differs <key> <expected> [--bool] : a line for SETTINGS when the
# value git uses is not the expected one
SETTINGS=()
setting_differs() {
	local key="$1" want="$2" have status=0
	shift 2
	have="$(git -C "${TARGET_ROOT}" config "$@" --get "${key}" 2>/dev/null)" || status=$?
	if [[ "${status}" -eq 1 ]]; then
		SETTINGS+=("${key} is not set")
	elif [[ "${status}" -ne 0 ]]; then
		SETTINGS+=("${key} has a value git cannot read")
	elif [[ "${have}" != "${want}" ]]; then
		SETTINGS+=("${key} is '${have}', install.sh writes '${want}'")
	fi
}
if ! STORE_FORMAT="$(sgf_store_format "${TARGET_ROOT}" 2>&1)"; then
	report FAIL settings "cannot tell the storage format: ${STORE_FORMAT}"
else
	setting_differs filter.sops.required true --bool
	setting_differs filter.sops.clean "${SGF_CLEAN_CMD}"
	setting_differs filter.sops.smudge "$(sgf_smudge_cmd "${STORE_FORMAT}")"
	setting_differs diff.sops.textconv "${SGF_TEXTCONV_CMD}"
	setting_differs merge.sops.driver "${SGF_MERGE_CMD}"
	if git -C "${TARGET_ROOT}" config --get-all filter.sops.process >/dev/null 2>&1; then
		SETTINGS+=("filter.sops.process is set: git runs it instead of the clean and smudge filters")
	fi
	if [[ "${#SETTINGS[@]}" -eq 0 ]]; then
		report ok settings "filter, diff and merge driver as install.sh writes them (format: ${STORE_FORMAT})"
	else
		report FAIL settings "git does not use the settings install.sh writes" "${SETTINGS[@]}" \
			"Run install.sh. If it says that another git config file overrides them, remove them there."
	fi
fi

# ── copy ────
# The installed scripts, compared with this checkout byte for byte: a
# checkout of the same version with other content (main, an edited
# vendored copy) is not installed either. INSTALLED must be what
# install.sh of this checkout writes: the copy reads it to notice an
# update.
INSTALLED_VERSION="$(sgf_version_of "${INSTALL_DIR}/lib.sh")"
VERSIONS="installed=${INSTALLED_VERSION:-none} checkout=${SGF_VERSION}"
COPY=()
if [[ -L "${INSTALL_DIR}" ]]; then
	COPY+=("${INSTALL_DIR} is a symlink: remove it")
elif [[ ! -d "${INSTALL_DIR}" ]]; then
	COPY+=("nothing is installed: ${INSTALL_DIR} does not exist")
else
	for runtime_script in ${SGF_RUNTIME_SCRIPTS}; do
		file="${INSTALL_DIR}/${runtime_script}"
		if [[ -L "${file}" ]]; then
			COPY+=("${runtime_script} is a symlink")
		elif [[ ! -f "${file}" ]]; then
			COPY+=("${runtime_script} is missing")
		elif ! cmp -s "${SCRIPT_DIR}/${runtime_script}" "${file}"; then
			COPY+=("${runtime_script} differs from the checkout")
		elif [[ "${runtime_script}" != "lib.sh" && ! -x "${file}" ]]; then
			COPY+=("${runtime_script} is not executable")
		fi
	done
	sgf_installed_note "${SCRIPT_DIR}" "${TARGET_ROOT}"
	if [[ -L "${INSTALL_DIR}/INSTALLED" ]] ||
		[[ "$(cat "${INSTALL_DIR}/INSTALLED" 2>/dev/null && printf x)" != "${SGF_INSTALLED_NOTE}x" ]]; then
		COPY+=("INSTALLED does not record this checkout and its version")
	fi
fi
if [[ "${#COPY[@]}" -eq 0 ]]; then
	report ok copy "${VERSIONS}: git runs the scripts of this checkout"
else
	# Which way to go: install.sh decides which code git runs from then on.
	if [[ ! -d "${INSTALL_DIR}" || -L "${INSTALL_DIR}" ]]; then
		COPY+=("Run install.sh.")
	elif [[ -n "${INSTALLED_VERSION}" ]] && ! sgf_version_ge "${SGF_VERSION}" "${INSTALLED_VERSION}"; then
		COPY+=("This checkout is OLDER than the installed copy (a branch from before an update?):"
			"install.sh here would install the older scripts. Run it only from the checkout you want.")
	else
		COPY+=("Run install.sh from this checkout, if you trust it: until then git runs the installed copy.")
	fi
	report FAIL copy "${VERSIONS}: git does not run the scripts of this checkout" "${COPY[@]}"
fi

# ── hooks ────
# hook_runs_installed_copy <file> <hook name> : true when the hook runs
# the installed harden-permissions.sh: it is, byte for byte, the hook
# install.sh writes, or a line of it that is not a comment holds the
# whole call, found through `git rev-parse --git-common-dir`, as in the
# lines install.sh prints for the hooks of other tools. A hook written
# by install.sh and changed since passes only that second test: with its
# last call commented out, its assignments alone do not. A hook of
# before v3.0.0 ran the script of the working tree.
hook_runs_installed_copy() {
	[[ "$(cat "$1" 2>/dev/null && printf x)" != "$(sgf_hook_text "$2" && printf x)" ]] || return 0
	awk '
	/^[ \t]*#/ { next }
	index($0, "git-common-dir") && index($0, "sops-git-filters/harden-permissions.sh") { found = 1 }
	END { exit !found }
	' "$1" 2>/dev/null
}
if [[ "${SOPS_FILTER_INSTALL_HOOKS:-1}" == "0" ]]; then
	report ok hooks "not checked: SOPS_FILTER_INSTALL_HOOKS=0, so install.sh writes none"
else
	HOOKS_DIR="$(sgf_hooks_dir "${TARGET_ROOT}")"
	HOOKS_DIR_P="$(sgf_physical_path "${HOOKS_DIR}" || true)"
	HOOKS_DIR_OWN=0
	if [[ -n "${HOOKS_DIR_P}" ]] &&
		sgf_hooks_dir_is_own "${HOOKS_DIR_P}" "${TARGET_ROOT}" "${GIT_DIR_P}" "${GIT_COMMON_P}"; then
		HOOKS_DIR_OWN=1
	fi
	missing=""
	outdated=""
	foreign=""
	not_executable=""
	for hook_name in ${SGF_HOOK_NAMES}; do
		file="${HOOKS_DIR}/${hook_name}"
		if [[ ! -f "${file}" ]]; then
			missing="${missing} ${hook_name}"
		elif ! hook_runs_installed_copy "${file}" "${hook_name}"; then
			if grep -qF "${SGF_HOOK_MARKER}" "${file}" 2>/dev/null; then
				outdated="${outdated} ${hook_name}"
			else
				foreign="${foreign} ${hook_name}"
			fi
		elif [[ ! -x "${file}" ]]; then
			not_executable="${not_executable} ${hook_name}"
		fi
	done
	HOOKS=()
	[[ -z "${missing}" ]] || HOOKS+=("missing:${missing}")
	[[ -z "${not_executable}" ]] || HOOKS+=("not executable, so git does not run them:${not_executable}")
	[[ -z "${outdated}" ]] || HOOKS+=("written by sops-git-filters, but they do not run the installed copy (an earlier release, or changed by hand):${outdated}")
	[[ -z "${foreign}" ]] || HOOKS+=("hooks of another tool that do not run the installed harden-permissions.sh:${foreign}")
	if [[ "${#HOOKS[@]}" -eq 0 ]]; then
		report ok hooks "${SGF_HOOK_NAMES} run the installed harden-permissions.sh"
	elif [[ "${HOOKS_DIR_OWN}" -eq 0 ]]; then
		# install.sh writes nothing into a directory other repositories use.
		report warn hooks "git runs the hooks from ${HOOKS_DIR}, which is not this repository's own" "${HOOKS[@]}" \
			"install.sh does not write there. Until each of them runs the line it prints, SOPS-managed" \
			"files are not set back to 0600 after a checkout, merge, rebase or commit."
	elif [[ -z "${missing}${not_executable}${outdated}" ]]; then
		report warn hooks "some hooks do not set SOPS-managed files back to 0600" "${HOOKS[@]}" \
			"Add the line install.sh prints to each of them, or use the hook sops-file-permissions" \
			"of the pre-commit framework (.pre-commit-hooks.yaml)."
	else
		report FAIL hooks "the permission hooks are not in place in ${HOOKS_DIR}" "${HOOKS[@]}" \
			"Run install.sh. A hook it says was changed by hand: delete it and run install.sh again."
	fi
fi

# ── attributes ────
# The same lines the guard blocks on (lib.sh): with one of them, `git add`
# may stage a secret in plaintext.
attributes_status=0
ATTRIBUTES="$(sgf_attribute_overrides "${TARGET_ROOT}" check.sh 2>&1)" || attributes_status=$?
lines_of "${ATTRIBUTES}"
if [[ "${attributes_status}" -ne 0 ]]; then
	report FAIL attributes "cannot tell: an attributes file git reads cannot be read" "${LINES[@]}" \
		"The encryption guard blocks every commit until it can read it."
elif [[ -n "${ATTRIBUTES}" ]]; then
	report FAIL attributes "a file that no commit carries can change which files are encrypted" "${LINES[@]}" \
		"git add obeys these lines and may stage a secret in plaintext; the encryption guard" \
		"blocks every commit while they are there. Remove them: what a path needs belongs in" \
		".gitattributes, in a commit (README, \"The pre-commit guard\")."
else
	report ok attributes "no attribute line outside the commits changes the filter of a path"
fi

# ── The line for a program ────
CHECK_DONE=1
if [[ -n "${FAILED}" ]]; then
	echo "result: fail${FAILED}"
	exit 1
fi
if [[ -n "${WARNED}" ]]; then
	echo "result: warn${WARNED}"
else
	echo "result: ok"
fi
exit 0
