#!/usr/bin/env bash

# ╔══════════════════════════════════════════════════════════════════╗
# ║  SOPS smudge filter for git                                      ║
# ║                                                                  ║
# ║  Git calls this script on checkout for any file matched by the   ║
# ║  "sops" filter in .gitattributes:                                ║
# ║                                                                  ║
# ║    Git repo ──[smudge]──▶ Working dir (checkout/pull)            ║
# ║                                                                  ║
# ║  It receives the stored blob (ciphertext) on stdin and must      ║
# ║  print the plaintext. The work is one `sops decrypt`; this       ║
# ║  wrapper exists for the case where that fails.                   ║
# ║                                                                  ║
# ║  Failure policy: this filter FAILS CLOSED. When sops cannot      ║
# ║  decrypt (an expired session with the key service, a key that    ║
# ║  is not on this machine), it prints nothing on stdout and exits  ║
# ║  non-zero, and git (filter.sops.required=true) stops the         ║
# ║  checkout. It never hands git the ciphertext instead: a .env     ║
# ║  full of ciphertext still parses, and services would start with  ║
# ║  garbage values.                                                 ║
# ║                                                                  ║
# ║  What it adds under the error of sops: what to check for the     ║
# ║  kinds of key THIS file names, and what state git is in now      ║
# ║  (it removed the working copy before it called the filter).      ║
# ║                                                                  ║
# ║  sops is started only for the key services this clone allows.    ║
# ║  A blob names the key service sops would ask (a KMS key, a Vault ║
# ║  address), and git runs this filter on any blob, also one of a   ║
# ║  branch that was only fetched (git diff, git log -p). So the     ║
# ║  key services are read first and compared with the git setting   ║
# ║  sops-git-filters.allow (lib.sh). A blob that names another one, ║
# ║  or whose keys cannot be read, fails here, and sops never sees   ║
# ║  it. age and PGP keys always pass.                               ║
# ║                                                                  ║
# ║  After a decryption it also removes what a merge or a re-key     ║
# ║  that was killed left under the git directory (lib.sh).          ║
# ║                                                                  ║
# ║  The storage format comes from install.sh, as the first          ║
# ║  argument in filter.sops.smudge. It is NOT read from             ║
# ║  .sops-filter.conf here: git checks files out in the order of    ║
# ║  their names, and in a new working tree (`git worktree add`)     ║
# ║  ".env" is written before ".sops-filter.conf" exists.            ║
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
	echo "ERROR: lib.sh is missing next to smudge-filter.sh (${SCRIPT_DIR}) — run install.sh of sops-git-filters again" >&2
	exit 1
fi
# shellcheck source=lib.sh
. "${SCRIPT_DIR}/lib.sh"

# filter.sops.smudge = <this script> <json|dotenv> %f
# install.sh writes the storage format into the command; git passes the
# filename as %f.
if [[ $# -ne 2 ]]; then
	echo "Usage: $0 <json|dotenv> <filename>" >&2
	echo "(If git printed this: run install.sh of sops-git-filters again.)" >&2
	exit 1
fi
STORE_FORMAT="$1"
FILENAME="$2"
# The name as the messages print it: one with a control character as git
# prints it (lib.sh), so that it cannot forge a line or a terminal escape.
sgf_quote_name "${FILENAME}"
SHOWN_NAME="${REPLY}"

# The top of the working tree, and the git directory of this worktree
# (for the sweep below), from one call to git: one line each. The "x"
# keeps the newlines at the end. A path with a newline in it makes more
# than two lines, which cannot be split with certainty: then git is asked
# for each path on its own.
LOCATIONS="$(git rev-parse --show-toplevel --absolute-git-dir 2>/dev/null && printf x)" || {
	echo "ERROR: not inside a git repository" >&2
	exit 1
}
LOCATIONS="${LOCATIONS%$'\n'x}"
GIT_DIR_ABS="${LOCATIONS#*$'\n'}"
if [[ "${GIT_DIR_ABS}" != *$'\n'* ]]; then
	PROJECT_ROOT="${LOCATIONS%%$'\n'*}"
else
	PROJECT_ROOT="$(git rev-parse --show-toplevel 2>/dev/null && printf x)" || true
	PROJECT_ROOT="${PROJECT_ROOT%$'\n'x}"
	GIT_DIR_ABS="$(git rev-parse --absolute-git-dir 2>/dev/null && printf x)" || true
	GIT_DIR_ABS="${GIT_DIR_ABS%$'\n'x}"
fi

if ! command -v sops >/dev/null 2>&1; then
	echo "ERROR: sops not found on PATH — cannot decrypt ${SHOWN_NAME}" >&2
	exit 1
fi

case "${STORE_FORMAT}" in
json) DECRYPT_ARGS=(--input-type json --output-type binary) ;;
dotenv) DECRYPT_ARGS=(--input-type dotenv --output-type dotenv) ;;
*)
	echo "ERROR: unknown storage format '${STORE_FORMAT}' in filter.sops.smudge — run install.sh of sops-git-filters again" >&2
	exit 1
	;;
esac
OTHER_FORMAT="$(sgf_other_format "${STORE_FORMAT}")"

# The stored blob is held for the hint below. It is ciphertext and text.
# The PLAINTEXT never passes through a variable here: sops writes it
# straight to git, byte for byte.
if ! SGF_CAPTURED="$(sgf_cat_counting_nuls)" || ! sgf_split_counted; then
	echo "ERROR: could not read the stored version of ${SHOWN_NAME} from git" >&2
	exit 1
fi
BLOB="${SGF_CONTENT}"
if [[ "${SGF_NUL_COUNT}" != "0" ]]; then
	echo "ERROR: the version of ${SHOWN_NAME} that git holds has NUL bytes: it is not a SOPS document." >&2
	exit 1
fi

# ── Only the key services this clone allows ────
# The blob names the key service sops would ask, and git runs this filter
# on any blob: one of a branch that was only fetched is enough (git diff,
# git log -p). So the key services are read first, and sops is started
# only when the list of this clone allows each of them (lib.sh, "The key
# services a clone may contact").
sgf_allow_load
refused_status=0
REFUSED="$(sgf_services_refused "${STORE_FORMAT}" "${BLOB}")" || refused_status=$?
if [[ "${refused_status}" -eq 1 ]]; then
	{
		echo "sops smudge filter: ${SHOWN_NAME} names a key service that this clone does not allow:"
		sgf_refusal "  " "${REFUSED}"
		echo "  If git was checking this file out (pull, checkout, merge, rebase), it removed the"
		echo "  working copy before it ran the filter, and it stops here: do NOT commit or stash now."
		echo "  The way back: README, \"When sops cannot decrypt\"."
	} >&2
	exit 1
fi

# refused_status 2: not a SOPS document in this format. Its keys cannot
# be read, so sops is not started on it; the lines below say what it is.
status=1
if [[ "${refused_status}" -eq 0 ]]; then
	status=0
	printf '%s' "${BLOB}" | sops decrypt "${DECRYPT_ARGS[@]}" \
		--filename-override "${FILENAME}" || status=$?
fi

if [[ "${status}" -eq 0 ]]; then
	sgf_warn_if_outdated "${SCRIPT_DIR}" "${PROJECT_ROOT}"
	# What a merge or a re-key that was killed left under the git
	# directory (lib.sh): a merge's holds plaintext. A checkout is the git
	# command that comes next most often. When there is nothing, this
	# starts no process. The same for a file with a secret in clear that
	# a killed install.sh left next to the installed copy.
	sgf_sweep_work_dirs "${GIT_DIR_ABS}" >/dev/null 2>&1 || true
	sgf_sweep_plaintext "${SCRIPT_DIR}" >/dev/null 2>&1 || true
	exit 0
fi

# ── No plaintext: say what to do, then fail ────
{
	if [[ "${refused_status}" -eq 0 ]]; then
		echo "sops smudge filter: cannot decrypt ${SHOWN_NAME} (sops' message is above)."
	else
		echo "sops smudge filter: cannot decrypt ${SHOWN_NAME}: sops was not started."
	fi
	if sgf_is_sops_doc "${STORE_FORMAT}" "${BLOB}"; then
		echo "  Are your keys or credentials available?"
		# shellcheck disable=SC2046  # one word per key type
		sgf_credential_hint "    " $(printf '%s' "${BLOB}" | sgf_doc_key_types)
	elif sgf_is_sops_doc "${OTHER_FORMAT}" "${BLOB}"; then
		echo "  Git holds this file in the ${OTHER_FORMAT} format, but this clone is set up for ${STORE_FORMAT}"
		echo "  (install.sh wrote that into filter.sops.smudge from .sops-filter.conf). Either a"
		echo "  storage-format change is not finished (README, \"Storage formats\"), or"
		echo "  .sops-filter.conf changed and install.sh has not run since."
	else
		echo "  The version git holds is not an encrypted SOPS document: it was committed"
		echo "  without the filter. install.sh lists such files and says how to fix them."
		if [[ "${refused_status}" -ne 0 ]]; then
			# What the check found: a few words, never a value.
			why="$(printf '%s' "${BLOB}" | sgf_doc_problem "${STORE_FORMAT}")"
			echo "  Found: ${why:-it is not a SOPS document}. The key services such a file names cannot"
			echo "  be read, so sops is not started on it (README, \"Allowed key services\")."
		fi
	fi
	echo "  If git was checking this file out (pull, checkout, merge, rebase), it removed the"
	echo "  working copy before it ran the filter, and it stops here: do NOT commit or stash now."
	echo "  The way back: README, \"When sops cannot decrypt\". preflight.sh tells you beforehand."
} >&2
exit 1
