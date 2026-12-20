#!/usr/bin/env bash

# ╔══════════════════════════════════════════════════════════════════╗
# ║  Re-key SOPS-managed files after .sops.yaml changed              ║
# ║                                                                  ║
# ║  You added or removed a recipient in .sops.yaml (a teammate's    ║
# ║  age key, a KMS key, the break-glass key). The files already in  ║
# ║  git are still encrypted for the OLD recipients, and the clean   ║
# ║  filter keeps it that way: it reuses the stored blob whenever    ║
# ║  the plaintext is unchanged, so touching and re-adding a file    ║
# ║  changes nothing.                                                ║
# ║                                                                  ║
# ║  This script runs `sops updatekeys` on the stored blobs and      ║
# ║  stages the result:                                              ║
# ║                                                                  ║
# ║    1. copy each SOPS-managed blob from the index into a private  ║
# ║       directory under .git/ (ciphertext only, never plaintext)   ║
# ║    2. `sops updatekeys` rewrites its key list to match the       ║
# ║       creation rule in .sops.yaml                                ║
# ║    3. `git update-index` stages the re-keyed blob                ║
# ║                                                                  ║
# ║  It prints the keys each file gains and loses. The working tree  ║
# ║  is not touched. Review the keys, then commit.                   ║
# ║                                                                  ║
# ║  Needs decryption access (sops must read the data key with one   ║
# ║  of the current recipients).                                     ║
# ║                                                                  ║
# ║  Key services: `sops updatekeys --yes` gets a stored blob only   ║
# ║  when the list of this clone (the git setting                    ║
# ║  sops-git-filters.allow, lib.sh) allows every key service it     ║
# ║  names. The new keys come from .sops.yaml and are known only     ║
# ║  from the result: one that names a key service outside the list  ║
# ║  is not staged. ADDING a key service to .sops.yaml: add it to    ║
# ║  the list first.                                                 ║
# ║                                                                  ║
# ║  --check needs no key: it runs `sops updatekeys` without --yes,  ║
# ║  with stdin from /dev/null. sops compares the keys of the        ║
# ║  document with those of its creation rule, prints the            ║
# ║  difference and stops at its question, before it asks for the    ║
# ║  data key. No key service is contacted, and nothing is staged.   ║
# ║  So --check does not ask the list either: it works in a clone    ║
# ║  without one (CI), and names the keys of any file.               ║
# ║  sops matches the creation rules itself: this script never       ║
# ║  parses .sops.yaml. Run it in CI next to the guard. It compares  ║
# ║  the names of the keys as sops reads them; who can decrypt only  ║
# ║  the keys can show.                                              ║
# ║                                                                  ║
# ║  REMOVING a recipient: updatekeys keeps the data key, and        ║
# ║  history keeps the old blobs. Whoever was removed could read     ║
# ║  everything until now. Rotate the secret VALUES; after editing   ║
# ║  them the clean filter encrypts with a fresh data key anyway.    ║
# ║                                                                  ║
# ║  Usage:                                                          ║
# ║    rekey.sh [--check | --dry-run] [--] [<path>...]               ║
# ║                                                                  ║
# ║    --check     tell which files name other keys than .sops.yaml, ║
# ║                and which keys; needs no key, stages nothing      ║
# ║    --dry-run   show which files would change, stage nothing      ║
# ║    <path>      limit to these files (default: every tracked      ║
# ║                file with filter=sops in the .gitattributes       ║
# ║                files of the index)                               ║
# ║                                                                  ║
# ║  Exit status: 0 done (or nothing to do), 1 at least one file     ║
# ║  could not be re-keyed. With --check: 0 every file names the     ║
# ║  keys of .sops.yaml, 1 at least one does not or could not be     ║
# ║  checked.                                                        ║
# ╚══════════════════════════════════════════════════════════════════╝

set -euo pipefail

# Byte-wise pattern matching, whatever the caller's locale is.
export LC_ALL=C
# echo prints its arguments as they are, also when the caller exported
# xpg_echo in BASHOPTS: the messages carry file names with C-style
# escapes (lib.sh, sgf_quote_name), which echo would turn back into
# control characters.
shopt -u xpg_echo

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! -r "${SCRIPT_DIR}/lib.sh" ]]; then
	echo "Error: lib.sh is missing next to rekey.sh (${SCRIPT_DIR})." >&2
	exit 1
fi
# shellcheck source=lib.sh
. "${SCRIPT_DIR}/lib.sh"

# MODE: rekey (the default), dry-run or check.
MODE=rekey
LIMIT=()
while [[ $# -gt 0 ]]; do
	case "$1" in
	--dry-run | -n | --check)
		new_mode=dry-run
		[[ "$1" != --check ]] || new_mode=check
		if [[ "${MODE}" != rekey && "${MODE}" != "${new_mode}" ]]; then
			echo "Error: --check and --dry-run do not go together." >&2
			exit 1
		fi
		MODE="${new_mode}"
		shift
		;;
	--help | -h)
		echo "Usage: rekey.sh [--check | --dry-run] [--] [<path>...]"
		exit 0
		;;
	--)
		shift
		while [[ $# -gt 0 ]]; do
			LIMIT[${#LIMIT[@]}]="$1"
			shift
		done
		;;
	-*)
		echo "Error: unknown option $1" >&2
		exit 1
		;;
	*)
		LIMIT[${#LIMIT[@]}]="$1"
		shift
		;;
	esac
done

PROJECT_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || {
	echo "Error: not inside a git repository." >&2
	exit 1
}
# Paths given on the command line are relative to where the caller stands.
CALLER_PREFIX="$(git rev-parse --show-prefix)"
cd "${PROJECT_ROOT}"

if ! command -v sops >/dev/null 2>&1; then
	echo "Error: sops not found on PATH." >&2
	exit 1
fi
if [[ ! -f .sops.yaml ]]; then
	echo "Error: .sops.yaml missing in ${PROJECT_ROOT}." >&2
	exit 1
fi
STORE_FORMAT="$(sgf_store_format "${PROJECT_ROOT}")" || exit 1
# The key services this clone allows (lib.sh), read once before sops is
# started for anything.
sgf_allow_load

# ── A private place for the ciphertext copies ────
# Under .git, in tree/ with .sops.yaml copied next to them: sops matches
# a creation rule's path_regex against the path relative to the config
# file, so the copies must sit at the same relative paths as the real
# files. Next to tree/, the file "pid": this run is alive as long as
# this process is. After kill -9 the directory stays; the smudge filter,
# install.sh and the merge driver remove it once this process is gone
# (lib.sh, sgf_sweep_work_dirs).
GIT_DIR_ABS="$(git rev-parse --absolute-git-dir)"
WORK="$(mktemp -d "${GIT_DIR_ABS}/sops-rekey.XXXXXX")"
trap 'rm -rf "${WORK}"' EXIT
trap 'exit 1' HUP INT TERM
sgf_work_dir_owner >"${WORK}/pid"
TREE="${WORK}/tree"
mkdir "${TREE}"
cp .sops.yaml "${TREE}/.sops.yaml"

rekeyed=0
unchanged=0
differ=0
failed=0

# ── The keys a file gains and loses ────
# sops updatekeys prints, on stdout and before it asks for the data key:
#
#   The following changes will be made to the file's groups:
#   Group 1
#       <a key both name>
#   +++ <a key .sops.yaml adds>
#   --- <a key .sops.yaml takes away>
#
# with "+++ shamir_threshold: N" and "--- shamir_threshold: N" when the
# number of key groups needed changes. The names are what sops prints
# for a key: an age recipient, a PGP fingerprint, a KMS ARN, a key URL.
CHANGES_HEADER="The following changes will be made to the file's groups:"

# key_changes (output of sops updatekeys on stdin) : one indented line
# per key added or removed. The key group is named only when there is
# more than one. A name of more than 200 characters (a post-quantum age
# recipient has about 2,000) is cut as the clean filter cuts it: its
# first 24 and last 8 characters and its length. A control character in
# a name, which only a hand-made document can hold, is printed as "?";
# a newline there splits the name, and its pieces are read as lines of
# their own: a piece that reads "+++ shamir_threshold: " and then
# anything but a number is shown as a name. Nothing decides on these
# lines: they only show the keys.
key_changes() {
	awk '
	function shown(name,    n) {
		gsub(/[[:cntrl:]]/, "?", name)
		n = length(name)
		if (n > 200) name = substr(name, 1, 24) "..." substr(name, n - 7) " (" n " characters)"
		return name
	}
	/^Group [0-9]+$/ { group = $2 + 0; if (group > 1) groups = 1; next }
	/^\+\+\+ shamir_threshold: [0-9]+$/ { now = substr($0, 23); next }
	/^--- shamir_threshold: [0-9]+$/ { was = substr($0, 23); next }
	/^\+\+\+ / || /^--- / {
		n++
		what[n] = (substr($0, 1, 1) == "+") ? "added:  " : "removed:"
		name[n] = shown(substr($0, 5))
		in_group[n] = group
	}
	END {
		for (i = 1; i <= n; i++) {
			suffix = groups ? " (key group " in_group[i] ")" : ""
			print "          " what[i] " " name[i] suffix
		}
		if (now == "") now = "none"
		if (was == "") was = "none"
		if (now != was) print "          shamir_threshold: " now " (was " was ")"
	}'
}

# check_entry <object id> <shown name> <copy> : --check for one copy. sops
# runs without --yes and reads /dev/null, so it stops at its question
# when the keys differ. Exit status 0 of sops, with no list of changes
# and the copy as it was: the keys are those of .sops.yaml. A list of
# changes, or a copy that changed: they differ. Anything else: sops
# could not check the file. --yes is never passed here.
check_entry() {
	local oid="$1" shown="$2" copy="$3" output status=0 after
	output="$(sops --config "${TREE}/.sops.yaml" updatekeys --input-type "${STORE_FORMAT}" "${copy}" </dev/null 2>&1)" || status=$?
	after="$(git hash-object --no-filters -- "${copy}" 2>/dev/null)" || after=""
	case "${output}" in
	*"${CHANGES_HEADER}"*)
		echo "differs  ${shown}"
		printf '%s\n' "${output}" | key_changes
		differ=$((differ + 1))
		;;
	*)
		if [[ "${status}" -eq 0 && "${after}" == "${oid}" ]]; then
			unchanged=$((unchanged + 1))
		elif [[ "${status}" -eq 0 && -n "${after}" ]]; then
			echo "differs  ${shown}: sops updatekeys changed the copy without asking"
			differ=$((differ + 1))
		else
			echo "FAILED  ${shown}: sops updatekeys could not check it, and said:" >&2
			# As below: the raw name of the copy, with "?" for a control
			# character.
			printf '%s\n' "${output}" | sed 's/[[:cntrl:]]/?/g; s/^/          /' >&2
			failed=$((failed + 1))
		fi
		;;
	esac
}

# rekey_entry <mode> <object id> <stage> <path> : one SOPS-managed index
# entry. It runs with errexit off (see below), so every command that
# writes is checked by hand: a file counts as re-keyed only when git
# really took the new version.
rekey_entry() {
	local mode="$1" oid="$2" stage="$3" path="$4" shown copy new_oid output refused
	# The name as the messages print it (lib.sh).
	sgf_quote_name "${path}"
	shown="${REPLY}"
	case "${mode}:${stage}" in
	120000:* | 160000:*) ;; # symlink or submodule: never filtered
	*:0)
		copy="${TREE}/${path}"
		if ! mkdir -p "$(dirname "${copy}")" ||
			! git cat-file blob "${oid}" >"${copy}"; then
			echo "FAILED  ${shown}: could not copy the stored version (see the message above)" >&2
			failed=$((failed + 1))
		elif ! sgf_blob_is_sops_doc "${STORE_FORMAT}" "${oid}"; then
			echo "FAILED  ${shown}: the stored version is not a SOPS document in the ${STORE_FORMAT} format (run install.sh for details)" >&2
			failed=$((failed + 1))
		elif [[ "${MODE}" == check ]]; then
			# Before the list is asked: sops stops at its question here and
			# contacts no key service, whatever the file names.
			check_entry "${oid}" "${shown}" "${copy}"
		elif ! refused="$(sgf_blob_services_refused "${STORE_FORMAT}" "${oid}")"; then
			# sops updatekeys --yes asks the key service the stored version
			# names for the data key: only one this clone allows.
			echo "FAILED  ${shown}: the stored version names a key service that this clone does not allow:" >&2
			sgf_refusal "          " "${refused}" >&2
			failed=$((failed + 1))
		elif ! output="$(sops --config "${TREE}/.sops.yaml" updatekeys --yes --input-type "${STORE_FORMAT}" "${copy}" 2>&1)"; then
			echo "FAILED  ${shown}: sops updatekeys said:" >&2
			# sops names the copy it was given, with the raw name in its path:
			# its control characters become "?" (an ESC would reach the
			# terminal), and every line stays indented under this one.
			printf '%s\n' "${output}" | sed 's/[[:cntrl:]]/?/g; s/^/          /' >&2
			# sops 3.13.0 and newer got the Vault addresses of the list from
			# sgf_allow_load and refuses any other by itself.
			case "${output}" in
			*"Allowlist does not allow"*)
				echo "          .sops.yaml names a Vault that this clone does not allow. To allow it (README, \"Allowed key services\"):" >&2
				echo "            git config --local --add ${SGF_ALLOW_KEY} 'hc_vault <address>'" >&2
				;;
			esac
			failed=$((failed + 1))
		elif ! new_oid="$(git hash-object --no-filters -- "${copy}")"; then
			echo "FAILED  ${shown}: could not read what sops updatekeys wrote (see the message above)" >&2
			failed=$((failed + 1))
		elif [[ "${new_oid}" == "${oid}" ]]; then
			unchanged=$((unchanged + 1))
		elif ! sgf_is_sops_doc "${STORE_FORMAT}" "$(cat "${copy}")"; then
			echo "FAILED  ${shown}: sops updatekeys returned something that is not a SOPS document" >&2
			failed=$((failed + 1))
		elif ! refused="$(sgf_services_refused "${STORE_FORMAT}" "$(cat "${copy}")")"; then
			# The new keys come from .sops.yaml, which no script here can
			# read the way sops does: they are known only from the result.
			# One that this clone would not decrypt is not staged.
			echo "FAILED  ${shown}: .sops.yaml gives it a key service that this clone does not allow:" >&2
			sgf_refused_list "              " "${refused}" >&2
			echo "          sops has already asked it to encrypt the data key: .sops.yaml cannot be checked" >&2
			echo "          beforehand. Nothing was staged for this file. If that is a key service of this" >&2
			echo "          repository, allow it in this clone and run rekey.sh again:" >&2
			sgf_allow_commands "              " "${refused}" >&2
			case $'\n'"${refused}" in
			*$'\n'"hc_vault "*) echo "          sops sent your Vault token to that address: if it is not yours, revoke the token." >&2 ;;
			esac
			echo "          README, \"Allowed key services\"." >&2
			failed=$((failed + 1))
		elif [[ "${MODE}" == dry-run ]]; then
			echo "would re-key  ${shown}"
			printf '%s\n' "${output}" | key_changes
			rekeyed=$((rekeyed + 1))
		elif git hash-object -w --no-filters -- "${copy}" >/dev/null &&
			git update-index --cacheinfo "${mode}" "${new_oid}" "${path}"; then
			echo "re-keyed  ${shown}"
			printf '%s\n' "${output}" | key_changes
			rekeyed=$((rekeyed + 1))
		else
			echo "FAILED  ${shown}: git could not stage the re-keyed version (see the message above); the index still holds the old one" >&2
			failed=$((failed + 1))
		fi
		;;
	*)
		echo "FAILED  ${shown}: unmerged (conflict in progress); resolve it first" >&2
		failed=$((failed + 1))
		;;
	esac
}

# ── Which files ────
# The SOPS-managed entries of the index, as the guard finds them
# (lib.sh): one `git ls-files` and one `git check-attr --cached` joined
# in awk, so only those entries reach bash. A bash loop over every
# tracked path took 19 seconds with 60,000 of them (audit A-01).
# --cached: the attributes of the .gitattributes files in the index.
# rekey.sh stages its result, and the commit that follows carries those,
# not an edit of .gitattributes that is not staged; the guard reads them
# the same way (audit A-11). Paths given on the command line limit the
# list, as pathspecs from where the caller stands.
#
# The whole list is read before anything is re-keyed: when git cannot
# list the index or answers out of order, nothing is staged.
SPEC=()
for item in ${LIMIT[@]+"${LIMIT[@]}"}; do
	if sgf_is_absolute "${item}"; then
		SPEC[${#SPEC[@]}]="${item}"
	else
		SPEC[${#SPEC[@]}]="${CALLER_PREFIX}${item}"
	fi
done
if ! LISTING="$(sgf_managed_entries "${PROJECT_ROOT}" rekey.sh "nothing was re-keyed" ${SPEC[@]+"${SPEC[@]}"})"; then
	echo "Error: could not list the SOPS-managed files of the index (see above). Nothing was re-keyed." >&2
	exit 1
fi

ENTRY_MODES=()
ENTRY_OIDS=()
ENTRY_STAGES=()
ENTRY_PATHS=()
while IFS= read -r line; do
	[[ -n "${line}" ]] || continue
	if ! sgf_unquote_path "${line#*$'\t'}"; then
		echo "Error: cannot read the name git printed for an index entry. Nothing was re-keyed." >&2
		exit 1
	fi
	meta="${line%%$'\t'*}"
	n="${#ENTRY_PATHS[@]}"
	ENTRY_PATHS[n]="${REPLY}"
	ENTRY_MODES[n]="${meta%% *}"
	meta="${meta#* }"
	ENTRY_OIDS[n]="${meta%% *}"
	ENTRY_STAGES[n]="${meta#* }"
done <<<"${LISTING}"

# Nothing managed: say whether the paths match anything at all.
if [[ "${#ENTRY_PATHS[@]}" -eq 0 && -z "$(git ls-files -- ${SPEC[@]+"${SPEC[@]}"})" ]]; then
	echo "No tracked files match."
	exit 0
fi

# `|| true`: errexit stays off inside rekey_entry. A command that fails
# there is reported and counted, and the next file is still tried.
for ((i = 0; i < ${#ENTRY_PATHS[@]}; i++)); do
	rekey_entry "${ENTRY_MODES[i]}" "${ENTRY_OIDS[i]}" "${ENTRY_STAGES[i]}" "${ENTRY_PATHS[i]}" || true
done

echo
case "${MODE}" in
check)
	echo "Check: ${unchanged} file(s) match .sops.yaml, ${differ} name other keys, ${failed} could not be checked."
	if [[ "${differ}" -gt 0 ]]; then
		echo "To give them the keys of .sops.yaml: rekey.sh (it needs a key that can decrypt them)."
	fi
	[[ "${differ}" -eq 0 && "${failed}" -eq 0 ]] || exit 1
	;;
dry-run)
	echo "Dry run: ${rekeyed} file(s) would be re-keyed, ${unchanged} already match .sops.yaml, ${failed} failed."
	;;
*)
	echo "${rekeyed} file(s) re-keyed and staged, ${unchanged} already match .sops.yaml, ${failed} failed."
	if [[ "${rekeyed}" -gt 0 ]]; then
		echo "Review the keys above, then commit."
	fi
	;;
esac
[[ "${failed}" -eq 0 ]] || exit 1
