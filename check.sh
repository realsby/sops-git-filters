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
# ║    attributes  no line in $GIT_DIR/info/attributes,              ║
# ║                core.attributesFile or the system file can change ║
# ║                the filter attribute of a path (the lines the     ║
# ║                guard blocks on)                                  ║
# ║    services    the list of key services sops may contact here    ║
# ║                (sops-git-filters.allow) is set: its values, and  ║
# ║                where git reads each from. "any", which switches  ║
# ║                the list off, is a warning                        ║
# ║                                                                  ║
# ║  Left to the other scripts: decryption, and whether a tracked    ║
# ║  secret names a key service outside that list (preflight.sh),    ║
# ║  the blobs in the index (encryption-guard.sh), file modes        ║
# ║  (harden-permissions.sh).                                        ║
# ║                                                                  ║
# ║  Output, on stdout: one line per check, which starts with ok,    ║
# ║  warn, FAIL or error (it could not finish) and the name of the   ║
# ║  check, with what to do on the lines under it. A warning is      ║
# ║  something install.sh does not change either (a hook of another  ║
# ║  tool, a shared hooks directory). The last line is for a         ║
# ║  program:                                                        ║
# ║    result: ok                                                    ║
# ║    result: warn <check>...                                       ║
# ║    result: fail <check>...                                       ║
# ║    result: error <check>...  (a check could not finish)          ║
# ║                                                                  ║
# ║  Usage:                                                          ║
# ║    check.sh [--help]                                             ║
# ║                                                                  ║
# ║  Exit status:                                                    ║
# ║    0  set up right (with or without warnings)                    ║
# ║    1  at least one check failed; the lines under it say what to  ║
# ║       do (usually: run install.sh)                               ║
# ║    2  the check could not run or finish (not a repository, an    ║
# ║       unknown argument, lib.sh missing, a file git reads that    ║
# ║       cannot be read, an unexpected error), and none failed      ║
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
# report <ok|warn|FAIL|error> <check> <text> [<line under it>...]
# "error": the check could not finish, so it has no answer.
FAILED=""
WARNED=""
ERRORS=""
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
	error) ERRORS="${ERRORS} ${name}" ;;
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
	local key="$1" want="$2" have origin status=0
	shift 2
	have="$(git -C "${TARGET_ROOT}" config "$@" --get "${key}" 2>/dev/null)" || status=$?
	if [[ "${status}" -eq 1 ]]; then
		SETTINGS+=("${key} is not set")
	elif [[ "${status}" -ne 0 ]]; then
		SETTINGS+=("${key} has a value git cannot read")
	elif [[ "${have}" != "${want}" ]]; then
		# Where git took it from: "file:<path>", "command line:", ...
		origin="$(git -C "${TARGET_ROOT}" config --show-origin --get "${key}" 2>/dev/null || true)"
		SETTINGS+=("${key} is '${have}' (${origin%%$'\t'*}), install.sh writes '${want}'")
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
			"Run install.sh. A value from another place than this repository's .git/config (named" \
			"in brackets) is not install.sh's to change: remove it there."
	fi
fi

# ── copy ────
# The installed scripts, compared with this checkout byte for byte: a
# checkout of the same version with other content (main, an edited
# vendored copy) is not installed either. Nobody else may be able to
# change them: they see the plaintext. INSTALLED is what install.sh of
# this checkout writes; the copy reads it to notice an update of that
# checkout, so another one there is a warning.
INSTALLED_VERSION="$(sgf_version_of "${INSTALL_DIR}/lib.sh")"
VERSIONS="installed=${INSTALLED_VERSION:-none} checkout=${SGF_VERSION}"
COPY=()
OPEN=""
INSTALLED_OTHER=0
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
	# The directory and what is in it: owned by this user, and no write
	# bit for the group or others (install.sh makes the directory 700).
	# Not on Windows, where Git Bash makes the modes up (README,
	# "Limitations").
	case "${OSTYPE:-}" in
	msys* | cygwin* | win*) ;;
	*)
		[[ -O "${INSTALL_DIR}" ]] || OPEN="${OPEN} (the directory belongs to another user)"
		while IFS= read -r file; do
			[[ -z "${file}" ]] || OPEN="${OPEN} ${file#"${INSTALL_DIR}"}"
		done < <(find "${INSTALL_DIR}" -maxdepth 1 \( -perm -0020 -o -perm -0002 \) -print 2>/dev/null || true)
		;;
	esac
	sgf_installed_note "${SCRIPT_DIR}" "${TARGET_ROOT}"
	if [[ -L "${INSTALL_DIR}/INSTALLED" ]] ||
		[[ "$(cat "${INSTALL_DIR}/INSTALLED" 2>/dev/null && printf x)" != "${SGF_INSTALLED_NOTE}x" ]]; then
		INSTALLED_OTHER=1
	fi
fi
[[ -z "${OPEN}" ]] || COPY+=("others can change the scripts git runs, which see the plaintext:${OPEN}"
	"Run: chmod -R go-w '${INSTALL_DIR}' (install.sh sets the directory, not an unchanged file).")
if [[ "${#COPY[@]}" -eq 0 && "${INSTALLED_OTHER}" -eq 0 ]]; then
	report ok copy "${VERSIONS}: git runs the scripts of this checkout"
elif [[ "${#COPY[@]}" -eq 0 ]]; then
	report warn copy "${VERSIONS}: git runs the scripts of this checkout, but INSTALLED records another checkout" \
		"The installed copy watches that one for updates. install.sh from this checkout records this one."
elif [[ -z "${OPEN}" || "${#COPY[@]}" -gt 2 ]]; then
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
else
	report FAIL copy "${VERSIONS}: git runs the scripts of this checkout, but others can change them" "${COPY[@]}"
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
	not_executable=""
	ours=""
	foreign=""
	for hook_name in ${SGF_HOOK_NAMES}; do
		file="${HOOKS_DIR}/${hook_name}"
		if [[ ! -e "${file}" && ! -L "${file}" ]]; then
			missing="${missing} ${hook_name}"
		elif [[ -f "${file}" && ! -L "${file}" ]] && grep -qF "${SGF_HOOK_MARKER}" "${file}" 2>/dev/null; then
			# A hook of this tool: install.sh replaces it when it is one it
			# wrote, byte for byte.
			if ! hook_runs_installed_copy "${file}" "${hook_name}"; then
				outdated="${outdated} ${hook_name}"
			elif [[ ! -x "${file}" ]]; then
				not_executable="${not_executable} ${hook_name}"
			else
				ours="${ours} ${hook_name}"
			fi
		elif [[ ! -f "${file}" || ! -x "${file}" ]] || ! hook_runs_installed_copy "${file}" "${hook_name}"; then
			# Another tool's hook, a symlink or no file at all: install.sh
			# leaves it alone and prints the line to add.
			foreign="${foreign} ${hook_name}"
		fi
	done
	HOOKS=()
	[[ -z "${missing}" ]] || HOOKS+=("missing:${missing}")
	[[ -z "${not_executable}" ]] || HOOKS+=("not executable, so git does not run them:${not_executable}")
	[[ -z "${outdated}" ]] || HOOKS+=("written by sops-git-filters, but they do not run the installed copy (an earlier release, or changed by hand):${outdated}")
	[[ -z "${foreign}" ]] || HOOKS+=("hooks of another tool (or symlinks, or not files) that do not run the installed harden-permissions.sh, or are not executable:${foreign}")
	if [[ "${HOOKS_DIR_OWN}" -eq 0 && -n "${ours}" ]]; then
		# install.sh takes the hooks it wrote out of a shared directory.
		HOOKS+=("written by install.sh, which removes them from a directory other repositories use:${ours}")
	fi
	if [[ "${#HOOKS[@]}" -eq 0 ]]; then
		report ok hooks "${SGF_HOOK_NAMES} run the installed harden-permissions.sh"
	elif [[ "${HOOKS_DIR_OWN}" -eq 0 ]]; then
		# install.sh writes nothing into a directory other repositories use.
		report warn hooks "git runs the hooks from ${HOOKS_DIR}, which is not this repository's own" "${HOOKS[@]}" \
			"install.sh does not write there. Until each of them runs the line it prints, SOPS-managed" \
			"files are not set back to 0600 after a checkout, merge, rebase or commit."
	elif [[ -z "${missing}${not_executable}${outdated}" ]]; then
		report warn hooks "some hooks do not set SOPS-managed files back to 0600" "${HOOKS[@]}" \
			"install.sh leaves them alone. Add the line it prints to each of them (and make them" \
			"executable), or use the hook sops-file-permissions of the pre-commit framework."
	else
		report FAIL hooks "the permission hooks are not in place in ${HOOKS_DIR}" "${HOOKS[@]}" \
			"Run install.sh. A hook it says was changed by hand: delete it and run install.sh again."
	fi
fi

# ── attributes ────
# The lines the guard blocks on (lib.sh), in the attribute files that no
# commit carries: $GIT_DIR/info/attributes, core.attributesFile and the
# system file. With one of them, `git add` may stage a secret in
# plaintext. An edit of a .gitattributes that is not staged is not
# looked at: the guard reads the attributes of the index and blocks the
# plaintext such an edit lets through. attr.tree and GIT_ATTR_SOURCE make
# `git add` read the attributes of a tree: a warning.
attributes_status=0
ATTRIBUTES="$(sgf_attribute_overrides "${TARGET_ROOT}" check.sh 2>&1)" || attributes_status=$?
lines_of "${ATTRIBUTES}"
ATTR_SOURCE=""
if [[ -n "${GIT_ATTR_SOURCE:-}" ]]; then
	ATTR_SOURCE="GIT_ATTR_SOURCE is set"
elif git -C "${TARGET_ROOT}" config attr.tree >/dev/null 2>&1; then
	ATTR_SOURCE="attr.tree is set"
fi
if [[ -n "${ATTR_SOURCE}" ]]; then
	ATTR_SOURCE="${ATTR_SOURCE}: git add takes the attributes from that tree, not from .gitattributes"
fi
if [[ "${attributes_status}" -ne 0 ]]; then
	# No answer: an attributes file, or the .gitattributes of the index,
	# could not be read (the message says which).
	report error attributes "could not finish: an attributes file could not be read" "${LINES[@]}" \
		"The encryption guard blocks every commit until it can read it." ${ATTR_SOURCE:+"${ATTR_SOURCE}"}
elif [[ -n "${ATTRIBUTES}" ]]; then
	report FAIL attributes "a file that no commit carries can change which files are encrypted" "${LINES[@]}" \
		"git add obeys these lines and may stage a secret in plaintext; the encryption guard" \
		"blocks every commit while they are there. Remove them: what a path needs belongs in" \
		".gitattributes, in a commit (README, \"The pre-commit guard\")." ${ATTR_SOURCE:+"${ATTR_SOURCE}"}
elif [[ -n "${ATTR_SOURCE}" ]]; then
	report warn attributes "the attributes git add uses may not be those of .gitattributes" "${ATTR_SOURCE}"
else
	report ok attributes "no line in info/attributes, core.attributesFile or the system file changes the filter"
fi

# ── services ────
# The key services sops may contact in this clone (lib.sh, "The key
# services a clone may contact"): the values git reads for
# sops-git-filters.allow, from whatever config file, each with the place
# it comes from. install.sh leaves every clone with a list: it writes one
# on its first run, unless git reads one already. So a clone without one
# is not set up as install.sh sets it up, and until it is, sops is
# started for no file that names a key service. "any" is a warning: the
# list is off, and install.sh keeps it that way. Which files name what is
# left to preflight.sh and install.sh, which read the blobs.
SERVICES=()
SERVICES_ANY=0
SERVICES_NAMED=0
while IFS= read -r line; do
	[[ -n "${line}" ]] || continue
	# "<origin>" TAB "<value>": file:.git/config, command line:, ...
	value="${line#*$'\t'}"
	origin="${line%%$'\t'*}"
	read -r first rest <<<"${value}" || true
	[[ "${first}" != "any" || -n "${rest}" ]] || SERVICES_ANY=1
	[[ "${first}" == "none" && -z "${rest}" ]] || SERVICES_NAMED=1
	sgf_quote_name "${value}  (${origin})"
	SERVICES+=("${REPLY}")
done < <(git -C "${TARGET_ROOT}" config --show-origin --get-all "${SGF_ALLOW_KEY}" 2>/dev/null || true)
if [[ "${#SERVICES[@]}" -eq 0 ]]; then
	report FAIL services "no list of key services is set (${SGF_ALLOW_KEY})" \
		"Until there is one, sops is started for no file that names a key service (age and PGP" \
		"keys need none). Run install.sh: it writes the list from the secrets of the default" \
		"branch (README, \"Allowed key services\")."
elif [[ "${SERVICES_ANY}" -eq 1 ]]; then
	report warn services "the list of key services is off (${SGF_ALLOW_KEY} holds \"any\")" "${SERVICES[@]}" \
		"sops is started for every key service a file names, as before v5.0.0: also a file of a" \
		"branch you only fetched. To switch the list on: git config --unset ${SGF_ALLOW_KEY} '^any\$'" \
		"in the file that holds it (README, \"Allowed key services\")."
elif [[ "${SERVICES_NAMED}" -eq 0 ]]; then
	report ok services "sops may contact no key service (${SGF_ALLOW_KEY}): age and PGP keys need none" "${SERVICES[@]}"
else
	report ok services "sops may contact only the key services these values allow (${SGF_ALLOW_KEY})" "${SERVICES[@]}"
fi

# ── The line for a program ────
# A failed check is an answer: 1, whatever else could not finish. Without
# one, a check that could not finish leaves the question open: 2.
CHECK_DONE=1
if [[ -n "${FAILED}" ]]; then
	echo "result: fail${FAILED}"
	exit 1
fi
if [[ -n "${ERRORS}" ]]; then
	echo "result: error${ERRORS}"
	exit 2
fi
if [[ -n "${WARNED}" ]]; then
	echo "result: warn${WARNED}"
else
	echo "result: ok"
fi
exit 0
