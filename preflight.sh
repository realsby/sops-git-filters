#!/usr/bin/env bash

# ╔══════════════════════════════════════════════════════════════════╗
# ║  Can sops decrypt right now? Ask BEFORE git needs it.            ║
# ║                                                                  ║
# ║  Git removes a SOPS-managed file from the working tree before it ║
# ║  runs the smudge filter. When sops cannot decrypt at that moment ║
# ║  (an expired cloud session, a key that is not on this machine),  ║
# ║  a pull, checkout or rebase stops half-way: the secret is gone   ║
# ║  from the working tree, some files are already written, and the  ║
# ║  plain retry fails. "When sops cannot decrypt: preflight and     ║
# ║  recovery" in the README gives the way back.                     ║
# ║                                                                  ║
# ║  This script finds that out first. It decrypts stored blobs to   ║
# ║  /dev/null: one for every set of keys the tracked SOPS-managed   ║
# ║  files name (with one .sops.yaml rule for all files that is a    ║
# ║  single decryption, one call to the key service). A "set" is the ║
# ║  whole access rule of a file: its key groups, the keys in each   ║
# ║  and the threshold. Nothing is written, and no plaintext is      ║
# ║  printed.                                                        ║
# ║                                                                  ║
# ║    ./utilities/sops-git-filters/preflight.sh && git pull         ║
# ║                                                                  ║
# ║  It checks the versions in the index, those of the current       ║
# ║  checkout, and no other commit: not the commits a pull would     ║
# ║  fetch, and not a local branch, tag or stash you switch to,      ║
# ║  merge or rebase onto. A file there may name other keys than     ║
# ║  the files you have now.                                         ║
# ║                                                                  ║
# ║  Usage:                                                          ║
# ║    preflight.sh [--quiet]                                        ║
# ║                                                                  ║
# ║    --quiet   print nothing when decryption works; the warnings   ║
# ║              about managed files that are not SOPS documents     ║
# ║              (they were not checked) and about attribute lines   ║
# ║              that no commit carries still go to stderr           ║
# ║                                                                  ║
# ║  A file that names a key service outside the list of this clone  ║
# ║  (the git setting sops-git-filters.allow, lib.sh) fails the      ║
# ║  check as a missing key does, and sops is not started for it:    ║
# ║  the filters would stop at it too.                               ║
# ║                                                                  ║
# ║  Exit status:                                                    ║
# ║    0  decryption works (or no SOPS-managed file is tracked)      ║
# ║    1  sops could not decrypt, or a file names a key service this ║
# ║       clone does not allow: do not pull, check out or rebase     ║
# ║    2  the check could not run or is incomplete (not a            ║
# ║       repository, sops missing, the index or a blob unreadable)  ║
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
	echo "preflight: lib.sh is missing next to preflight.sh (${SCRIPT_DIR})." >&2
	exit 2
fi
# shellcheck source=lib.sh
. "${SCRIPT_DIR}/lib.sh"

QUIET=0
while [[ $# -gt 0 ]]; do
	case "$1" in
	--quiet | -q)
		QUIET=1
		shift
		;;
	--help | -h)
		echo "Usage: preflight.sh [--quiet]"
		exit 0
		;;
	*)
		echo "preflight: unknown argument: $1" >&2
		echo "Usage: preflight.sh [--quiet]" >&2
		exit 2
		;;
	esac
done

TARGET_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || {
	echo "preflight: not inside a git repository." >&2
	exit 2
}
if ! command -v sops >/dev/null 2>&1; then
	echo "preflight: sops not found on PATH." >&2
	exit 2
fi
STORE_FORMAT="$(sgf_store_format "${TARGET_ROOT}")" || exit 2

case "${STORE_FORMAT}" in
json) DECRYPT_ARGS=(--input-type json --output-type binary) ;;
dotenv) DECRYPT_ARGS=(--input-type dotenv --output-type dotenv) ;;
esac
# The key services this clone allows (lib.sh), read once before sops is
# started for anything.
sgf_allow_load "${TARGET_ROOT}"

# access_of <format>   (SOPS document on stdin)
# Prints everything in the metadata of a document that decides who can
# decrypt it: the key groups in their order, the keys in each of them and
# the threshold. That is the metadata without the fields that differ from
# file to file by nature (the encrypted data key, the time stamps, the
# MAC) and without the version of sops that wrote the file, which says
# nothing about who can read it. Two documents with the same output need
# the same keys, so one decryption answers for both. Group boundaries
# count: recipients A and B in one group (either key will do) are not
# the same as A and B in two groups (both are needed).
#
# Those fields are left out only where sops writes them, not wherever
# their name appears. The encryption context of an AWS KMS key is a map
# of names the user chose, and a key policy can allow Decrypt with one
# context and refuse it with another: an entry there named "enc" or
# "created_at" is part of the access rule.
#
# Only metadata that sops stores in clear is read. Returns 1 when the
# document cannot be read that way: the caller then checks that file on
# its own.
access_of() {
	case "$1" in
	json)
		# The parser that checked the document (lib.sh) knows where each
		# field sits, however the document is laid out.
		awk -v access=1 "${SGF_AWK_IS_TOKEN}${SGF_AWK_META}${SGF_AWK_JSON}"
		;;
	dotenv)
		# The dotenv store writes the metadata flat. The data key and the
		# time of a key entry are dropped:
		#   sops_kms__list_0__map_enc
		#   sops_key_groups__list_1__map_age__list_0__map_created_at
		# A name in the encryption context of a kms entry is kept:
		#   sops_kms__list_0__map_context__map_enc
		awk '
		/^sops_/ {
			key = $0
			sub(/=.*/, "", key)
			if (key == "sops_mac") { mac++; next }
			if (key == "sops_lastmodified" || key == "sops_version") next
			if (key ~ /^sops_(key_groups__list_[0-9]+__map_)?[a-z_]+__list_[0-9]+__map_(enc|created_at)$/) next
			sub(/\r$/, "")
			print
		}
		END { if (mac != 1) exit 1 }
		'
		;;
	esac
}

# ── Can the files be listed at all? ────
# The loop below reads this list through a process substitution, whose
# exit status is lost. A list that is cut short (an index that cannot be
# read) must not look like "nothing to check": ask once here, where the
# status counts.
if ! sgf_ls_managed "${TARGET_ROOT}" >/dev/null; then
	echo "preflight: cannot list the tracked files and their attributes (git's message is above)." >&2
	exit 2
fi

# ── Walk the tracked SOPS-managed files ────
# One decryption per distinct answer of access_of. Blobs that are not
# SOPS documents in this repository's storage format are not checked:
# they are install.sh's and the guard's business, and nothing can decrypt
# them. A blob that cannot be read at all makes the check incomplete.
checked=0
failed=0
unreadable=0
not_documents=0
seen_sets=""

previous_path=""
while IFS= read -r -d '' record; do
	# "<mode> <object id> <stage>" TAB <path> (lib.sh). An unmerged path
	# is listed once per stage; its first entry stands for it.
	path="${record#*$'\t'}"
	[[ "${path}" != "${previous_path}" ]] || continue
	previous_path="${path}"
	# The name as the messages print it (lib.sh).
	sgf_quote_name "${path}"
	shown="${REPLY}"

	mode="${record%% *}"
	sha="${record#* }"
	sha="${sha%% *}"
	if [[ -z "${sha}" ]]; then
		echo "preflight: cannot read the index entry of ${shown}." >&2
		unreadable=$((unreadable + 1))
		continue
	fi
	# A symlink or a submodule: git never runs a filter on these.
	[[ "${mode}" != "120000" && "${mode}" != "160000" ]] || continue

	doc_status=0
	sgf_blob_is_sops_doc "${STORE_FORMAT}" "${sha}" "${TARGET_ROOT}" || doc_status=$?
	case "${doc_status}" in
	0) ;;
	1)
		not_documents=$((not_documents + 1))
		continue
		;;
	*)
		echo "preflight: cannot read the stored version of ${shown}." >&2
		unreadable=$((unreadable + 1))
		continue
		;;
	esac

	# The same access as a file that was checked already? Compared by a
	# hash of what access_of prints. A layout it does not know gets an id
	# of its own, so that file is decrypted in any case.
	if ! set_id="$(git -C "${TARGET_ROOT}" cat-file blob "${sha}" | access_of "${STORE_FORMAT}" | git hash-object --stdin)"; then
		set_id="blob-${sha}"
	fi
	case "${seen_sets}" in
	*"|${set_id}|"*) continue ;;
	esac
	seen_sets="${seen_sets}|${set_id}|"

	checked=$((checked + 1))
	# The filters start sops only for key services this clone allows, and
	# so does this check: a file that names another one would stop a
	# checkout as surely as a missing key.
	if ! refused="$(sgf_blob_services_refused "${STORE_FORMAT}" "${sha}" "${TARGET_ROOT}")"; then
		failed=$((failed + 1))
		{
			echo "preflight: ${shown} names a key service that this clone does not allow:"
			sgf_refusal "  " "${refused}"
		} >&2
		continue
	fi
	# sops' own message is the reason, so its stderr is left alone.
	if git -C "${TARGET_ROOT}" cat-file blob "${sha}" |
		sops decrypt "${DECRYPT_ARGS[@]}" --filename-override "${path}" >/dev/null; then
		continue
	fi
	failed=$((failed + 1))
	{
		echo "preflight: sops cannot decrypt ${shown} (its message is above)."
		echo "  Are your keys or credentials available?"
		# shellcheck disable=SC2046  # one word per key type
		sgf_credential_hint "    " $(git -C "${TARGET_ROOT}" cat-file blob "${sha}" | sgf_doc_key_types)
	} >&2
done < <(sgf_ls_managed "${TARGET_ROOT}")

# ── Attribute lines that no commit carries ────
# A line such as ".env -filter" in .git/info/attributes takes the filter
# off a path (sgf_attribute_overrides, lib.sh). Git then runs no smudge
# filter there, so a checkout of that path cannot stop half-way, which
# is what this script answers: its exit status stays. But `git add`
# stages that file in plaintext, and the walk above did not see it. A
# warning, which --quiet does not hide, as below. A file that cannot be
# read gets its own line from lib.sh.
if overrides="$(sgf_attribute_overrides "${TARGET_ROOT}" preflight)" && [[ -n "${overrides}" ]]; then
	{
		echo "preflight: these lines in a file that no commit carries can change which files are encrypted:"
		printf '%s\n' "${overrides}" | sed 's/^/  /'
		echo "  git add obeys them and may stage a secret in plaintext, and this check does not"
		echo "  see a file they take the filter off. Remove them (README, \"The pre-commit guard\")."
	} >&2
fi

if [[ "${failed}" -ne 0 ]]; then
	{
		echo "preflight: do NOT pull, check out, merge or rebase now. Git would stop half-way"
		echo "  and remove the working copy of the secret. Fix the access first and run this again."
	} >&2
	exit 1
fi

# Not a failed decryption, but not an answer either.
if [[ "${unreadable}" -ne 0 ]]; then
	echo "preflight: the check is incomplete: ${unreadable} file(s) could not be read from git (see above)." >&2
	exit 2
fi

if [[ "${QUIET}" -eq 0 ]]; then
	if [[ "${checked}" -eq 0 ]]; then
		echo "preflight: no encrypted SOPS-managed file is tracked here; nothing to check."
	else
		echo "preflight: decryption works (${checked} set(s) of keys checked)."
	fi
fi
# A warning, not a report of success: --quiet does not hide it (audit
# S4). The exit status stays 0: these files (committed without the
# filter, or in the other storage format) cannot be decrypted with any
# key, so they say nothing about the access this script asks about.
# install.sh lists them, and the guard blocks commits while they are
# tracked.
if [[ "${not_documents}" -ne 0 ]]; then
	echo "preflight: ${not_documents} SOPS-managed file(s) are not encrypted SOPS documents in the ${STORE_FORMAT} format and were not checked; run install.sh for the list." >&2
fi
