#!/usr/bin/env bash
# File names and file contents that tend to break shell tools.
# shellcheck disable=SC2154  # OUT/RC/TOOL/AGE_* come from tests/lib.sh
# shellcheck disable=SC2016  # the $(...) and backticks below are meant literally

# Names with spaces, quotes, shell syntax, glob characters, a newline, a
# leading dash, and one that looks like git's ":<stage>:<path>" syntax.
# They must be encrypted, come back byte for byte, and run nothing.
test_names_awkward_file_names_round_trip() {
	new_repo origin
	printf 'secrets/** filter=sops diff=sops\n*.secret filter=sops diff=sops\n' >.gitattributes
	git add .gitattributes
	git commit -q -m "attributes"

	mkdir secrets
	local names=(
		'with space.txt'
		"quote'single.txt"
		'quote"double.txt'
		'dollar$(touch PWNED1).txt'
		'back`touch PWNED2`tick.txt'
		'semi;touch PWNED3;.txt'
		'-rf'
		'--output=x'
		'glob*star[1]?.txt'
		$'new\nline.txt'
		$'tab\there.txt'
		'pipe|amp&.txt'
		'#hash !bang.txt'
		'%f percent %s.txt'
		'back\slash.txt'
	)
	# The names the file system takes (on Windows none with a colon, a
	# backslash, * ? " | or a control character); the others are named
	# in a skip at the end.
	local name i=0 top='2:top.secret'
	file_system_takes "${names[@]}" "${top}"
	names=()
	for name in "${TAKEN[@]}"; do
		[[ "${name}" == "${top}" ]] || names+=("${name}")
	done
	case " ${REFUSED[*]-} " in
	*" ${top} "*) top='top.secret' ;;
	esac
	for name in "${names[@]}"; do
		i=$((i + 1))
		printf 'SECRET-%s\n' "${i}" >"secrets/${name}"
	done
	printf 'SECRET-top\n' >"${top}"
	git add secrets "./${top}"
	git commit -q -m "awkward names"

	run "${TOOL}/encryption-guard.sh"
	assert_eq "${RC}" "0" "guard exit status"

	# Every stored blob is ciphertext.
	local record id count=0
	while IFS= read -r -d '' record; do
		id="${record%%$'\t'*}"
		id="${id#* }"
		id="${id%% *}"
		count=$((count + 1))
		if git cat-file blob "${id}" | grep -q 'SECRET-'; then
			fail "plaintext in the blob of: ${record#*$'\t'}"
		fi
	done < <(git ls-files -s -z -- secrets "./${top}")
	assert_eq "${count}" "$((${#names[@]} + 1))" "number of managed files"

	# Round trip: move the working copies away, check them out again.
	cp -R secrets ../expected-secrets
	cp "./${top}" ../expected-top
	mv secrets ../moved-secrets
	mv "./${top}" ../moved-top
	git checkout -- .
	diff -r secrets ../expected-secrets
	cmp "./${top}" ../expected-top
	assert_eq "$(git status --porcelain)" "" "git status after checkout"
	"${TOOL}/harden-permissions.sh" --quiet
	cd ..

	# The same through a fresh clone and install.sh's decrypt pass.
	fresh_clone origin clone
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status"
	diff -r secrets ../expected-secrets
	cmp "./${top}" ../expected-top
	assert_eq "$(git status --porcelain)" "" "git status after install.sh"
	cd ..

	# No file name was ever run as a command.
	assert_eq "$(find . -name 'PWNED*' | wc -l | tr -d ' ')" "0" "files created by injected commands"
	skip_if_refused
}

# A file name with a control character is printed as git prints it: in
# double quotes, with C-style escapes. A newline in the name cannot start
# a line of its own in a message, nor an ESC a terminal escape (audit
# SEC-007). Every script that names a file, each with such a name. The
# filters and the merge driver get the name as an argument, as git gives
# it; the others find it in the index. No file of that name is made.
#
# quoted_names_in_messages [<VAR=value>...] : the checks, with these
# variables in the environment of every script
quoted_names_in_messages() {
	local name=$'red\033[31m\nline.secret' shown='"red\033[31m\nline.secret"' oid
	local with=(env "$@")
	index_takes "${name}"
	[[ ${#REFUSED[@]} -eq 0 ]] || skip "git takes no index entry named $(printf '%q' "${name}")"

	new_repo dotenv-repo dotenv
	run "${with[@]}" "${TOOL}/clean-filter.sh" "${name}" <<<'A=1'
	assert_eq "${RC}" "0" "clean filter exit status"
	assert_contains "${OUT}" "encrypting new file ${shown}"$'\n' "clean filter"
	assert_not_contains "${OUT}" $'\033' "clean filter"

	run "${with[@]}" "${TOOL}/smudge-filter.sh" dotenv "${name}" <<<'A=not encrypted'
	assert_ne "${RC}" "0" "smudge filter exit status"
	assert_contains "${OUT}" "cannot decrypt ${shown} (" "smudge filter"
	assert_not_contains "${OUT}" $'\033' "smudge filter"

	# A SOPS document in a shape the filter refuses (a metadata name of a
	# newer sops): refused as the working copy, stored unchanged as the
	# blob git holds.
	printf 'A=1\n' | sops encrypt --input-type dotenv --output-type dotenv --filename-override any.secret >../doc
	printf 'sops_new_field=x\n' >>../doc
	run "${with[@]}" "${TOOL}/clean-filter.sh" "${name}" <../doc
	assert_ne "${RC}" "0" "clean filter exit status, a refused shape"
	assert_contains "${OUT}" "the working copy of ${shown} is a SOPS document in a shape" "clean filter, a refused shape"
	assert_not_contains "${OUT}" $'\033' "clean filter, a refused shape"
	oid="$(git hash-object -w ../doc)"
	git update-index --add --cacheinfo "100644,${oid},${name}"
	run "${with[@]}" "${TOOL}/clean-filter.sh" "${name}" <../doc
	assert_eq "${RC}" "0" "clean filter exit status, the refused shape git holds"
	assert_contains "${OUT}" "sops clean filter: ${shown} holds the SOPS document git holds" "clean filter, the refused shape git holds"
	assert_not_contains "${OUT}" $'\033' "clean filter, the refused shape git holds"
	git rm -q --cached -- "${name}"

	# A conflict in the dotenv format: the message names the file, the
	# backup git mergetool leaves, and the commands to paste.
	printf 'A=1\n' >../base
	printf 'A=2\n' >../ours
	printf 'A=3\n' >../theirs
	run "${with[@]}" "${TOOL}/merge-driver.sh" ../base ../ours ../theirs 7 "${name}"
	assert_eq "${RC}" "1" "merge driver exit status"
	assert_contains "${OUT}" "CONFLICT in ${shown}: both sides" "merge driver"
	assert_contains "${OUT}" 'plaintext backup "red\033[31m\nline.secret.orig", which' "merge driver"
	assert_contains "${OUT}" "git checkout --theirs -- \$'" "merge driver, the command to paste"
	assert_contains "${OUT}" "/red\\033[31m\\nline.secret'   (or --ours)" "merge driver, the command to paste"
	assert_not_contains "${OUT}" $'\033' "merge driver"
	cd ..

	new_repo repo
	oid="$(printf 'A=1\n' | sops encrypt --input-type binary --output-type json --filename-override any.secret | git hash-object -w --stdin)"
	git update-index --add --cacheinfo "100644,${oid},${name}"

	run "${with[@]}" SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/preflight.sh"
	assert_eq "${RC}" "1" "preflight.sh exit status"
	assert_contains "${OUT}" "sops cannot decrypt ${shown} (" "preflight.sh"
	assert_not_contains "${OUT}" $'\033' "preflight.sh"

	# One more recipient: the keys change. Without the key, sops updatekeys
	# fails, and what it said, which names the file, is shown too.
	write_sops_yaml "${AGE_PUB_B}"
	run "${with[@]}" SOPS_AGE_KEY_FILE="${NO_KEY}" "${TOOL}/rekey.sh"
	assert_eq "${RC}" "1" "rekey.sh exit status without the key"
	assert_contains "${OUT}" "FAILED  ${shown}: sops updatekeys said:"$'\n' "rekey.sh without the key"
	assert_contains "${OUT}" "red?[31m" "rekey.sh without the key: what sops said, with the ESC as ?"
	assert_not_contains "${OUT}" $'\033' "rekey.sh without the key"
	run "${with[@]}" "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "rekey.sh exit status"
	assert_contains "${OUT}" "re-keyed  ${shown}"$'\n' "rekey.sh"
	assert_not_contains "${OUT}" $'\033' "rekey.sh"

	# Committed in plaintext: install.sh lists it.
	oid="$(printf 'A=1\n' | git hash-object -w --stdin)"
	git update-index --cacheinfo "100644,${oid},${name}"
	run "${with[@]}" "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status"
	assert_contains "${OUT}" $'\n'"   - ${shown}  (index)" "install.sh"
	assert_not_contains "${OUT}" $'\033' "install.sh"

	run "${with[@]}" "${TOOL}/encryption-guard.sh"
	assert_eq "${RC}" "1" "guard exit status"
	assert_contains "${OUT}" $'\n'"   - ${shown}  (" "guard"
	assert_not_contains "${OUT}" $'\033' "guard"
}

# harden-permissions.sh runs without lib.sh: when it cannot chmod a file
# whose name holds a control character, it prints that character as "?".
# A name with a backslash and digits stays as it is, also when the caller
# exports xpg_echo in BASHOPTS. A stand-in chmod fails.
#
# harden_names_in_messages [<VAR=value>...] : the checks, with these
# variables in the environment of harden-permissions.sh
harden_names_in_messages() {
	local ctrl=$'red\033[31m\nline.secret' lit='lit\033[32m.secret' name oid
	index_takes "${ctrl}" "${lit}"
	[[ ${#REFUSED[@]} -eq 0 ]] || skip "git takes no index entry named $(printf '%q ' "${REFUSED[@]}")"
	new_repo repo
	oid="$(printf 'A=1\n' | git hash-object -w --stdin)"
	for name in "${ctrl}" "${lit}"; do
		printf 'A=1\n' >"${name}" 2>/dev/null || skip "the file system takes no file named $(printf '%q' "${name}")"
		git update-index --add --cacheinfo "100644,${oid},${name}"
	done
	stub ../bin chmod <<'STUB'
exit 1
STUB
	run env "$@" PATH="$(pwd)/../bin:${PATH}" "${TOOL}/harden-permissions.sh"
	assert_eq "${RC}" "1" "harden-permissions.sh exit status"
	assert_contains "${OUT}" "Could not chmod 600 red?[31m?line.secret"$'\n' "harden-permissions.sh"
	assert_contains "${OUT}" "Could not chmod 600 lit\\033[32m.secret"$'\n' "harden-permissions.sh"
	assert_not_contains "${OUT}" $'\033' "harden-permissions.sh"
}

test_harden_permissions_shows_a_control_character_as_a_question_mark() {
	harden_names_in_messages
}

test_harden_permissions_names_stay_as_they_are_with_xpg_echo() {
	harden_names_in_messages BASHOPTS=xpg_echo
}

test_names_with_control_characters_are_quoted_in_messages() {
	quoted_names_in_messages
}

# The same with xpg_echo exported in BASHOPTS by the caller (bash 4.1 and
# later read it at start): echo would turn the escapes of a quoted name
# back into a newline and an ESC, and take a layer of escapes off the
# commands to paste. Bash before 4.1 reads no BASHOPTS; there this shows
# nothing and passes.
test_names_stay_quoted_when_the_caller_exports_xpg_echo() {
	quoted_names_in_messages BASHOPTS=xpg_echo
}

test_content_json_round_trips_byte_for_byte() {
	new_repo repo
	printf 'caf\351=latin1\n\377\376 not utf-8\n' >latin1.secret
	printf 'no trailing newline' >nonl.secret
	printf 'three trailing newlines\n\n\n' >manynl.secret
	printf 'A=1\r\nB=2\r\n' >crlf.secret
	printf '  \t \n' >blank.secret
	printf '%s\n' '-n' '-e \x41' '%s %d \\n $HOME `id` $(id)' >format.secret
	awk 'BEGIN { for (i = 0; i < 20000; i++) print "line " i " of a larger file" }' >large.secret

	mkdir ../expected ../moved
	cp ./*.secret ../expected/
	git add ./*.secret
	git commit -q -m "edge cases"
	mv ./*.secret ../moved/
	git checkout -- .

	local file
	for file in ../expected/*.secret; do
		cmp "${file}" "$(basename "${file}")" || fail "$(basename "${file}") changed in the round trip"
	done
	assert_eq "$(git status --porcelain)" "" "git status"
}

# With diff=sops, git diff and git log -p show plaintext; what leaves the
# machine (patches, objects) stays ciphertext.
test_diff_is_plaintext_but_patches_are_not() {
	new_repo repo
	printf 'TOKEN=v1\n' >.env
	git add .env
	git commit -q -m "v1"
	printf 'TOKEN=v2\n' >.env

	assert_contains "$(git diff)" "+TOKEN=v2" "git diff"
	git commit -q -am "v2"
	assert_contains "$(git log -p -1 --format=%s)" "+TOKEN=v2" "git log -p"
	assert_not_contains "$(git format-patch -1 --stdout)" "TOKEN=v2" "git format-patch"
	assert_not_contains "$(git cat-file -p HEAD:.env)" "TOKEN=v2" "the committed blob"
}
