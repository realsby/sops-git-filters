#!/usr/bin/env bash
# The files under examples/ are what people copy. They must do what
# their comments say (audit N5).
# shellcheck disable=SC2154  # OUT/RC/TOOL/SGF_TOOL_DIR come from tests/lib.sh and run.sh

DOTENV_NAMES=".env .env.local .env.production prod.env deep/er/.env deep/er/.env.local deep/prod.env"

# The example patterns reach every dotenv name, at every depth, and leave
# the template alone. Before, only ".env" was covered: .env.local or
# prod.env were committed in plaintext without a word.
test_examples_gitattributes_covers_the_dotenv_names() {
	git_init repo
	cd repo || exit 1
	cp "${SGF_TOOL_DIR}/examples/gitattributes" .gitattributes

	local name attr
	for name in ${DOTENV_NAMES}; do
		for attr in filter diff merge; do
			assert_eq "$(git check-attr "${attr}" -- "${name}")" "${name}: ${attr}: sops" "attribute of ${name}"
		done
		# -text: no line-ending conversion, which would put CRs into the
		# ciphertext with core.autocrlf=true (audit A-07).
		assert_eq "$(git check-attr text -- "${name}")" "${name}: text: unset" "attribute of ${name}"
	done
	# The template: no filter, and an ordinary text file for diff, merge
	# and line endings ("unset" would make it binary).
	for name in .env.example deep/.env.example; do
		for attr in filter diff merge text; do
			assert_eq "$(git check-attr "${attr}" -- "${name}")" "${name}: ${attr}: unspecified" "attribute of ${name}"
		done
	done
	for name in README.md env environment.txt src/env.js; do
		assert_eq "$(git check-attr filter -- "${name}")" "${name}: filter: unspecified" "attribute of ${name}"
	done
}

# The creation rule of the example .sops.yaml matches the same names, or
# `git add` of such a file would fail for want of a rule.
test_examples_sops_yaml_rule_matches_the_same_names() {
	local regex name
	regex="$(sed -n 's/^ *- path_regex: //p' "${SGF_TOOL_DIR}/examples/sops.yaml" | head -1)"
	assert_ne "${regex}" "" "the first path_regex of examples/sops.yaml"
	for name in ${DOTENV_NAMES}; do
		printf '%s\n' "${name}" | grep -Eq -- "${regex}" || fail "${regex} does not match ${name}"
	done
	for name in environment.txt src/env.js; do
		if printf '%s\n' "${name}" | grep -Eq -- "${regex}"; then
			fail "${regex} matches ${name}"
		fi
	done
}

# End to end with the example patterns: the variants are encrypted, the
# template is stored as it is, and the guard agrees.
test_examples_gitattributes_end_to_end() {
	new_repo repo
	cp "${SGF_TOOL_DIR}/examples/gitattributes" .gitattributes
	printf 'TOKEN=local-secret\n' >.env.local
	printf 'TOKEN=prod-secret\n' >prod.env
	printf 'TOKEN=put-your-token-here\n' >.env.example
	git add .gitattributes .env.local prod.env .env.example
	git commit -q -m "dotenv files under other names"

	assert_contains "$(stored .env.local)" 'ENC[AES256_GCM,data:' "stored .env.local"
	assert_not_contains "$(stored .env.local)" "local-secret" "stored .env.local"
	assert_contains "$(stored prod.env)" 'ENC[AES256_GCM,data:' "stored prod.env"
	assert_not_contains "$(stored prod.env)" "prod-secret" "stored prod.env"
	assert_eq "$(stored .env.example)" "TOKEN=put-your-token-here" "the template is stored as it is"

	run "${TOOL}/encryption-guard.sh"
	assert_eq "${RC}" "0" "encryption-guard.sh exit status"

	printf 'TOKEN=put-your-token-here\nMORE=\n' >.env.example
	assert_contains "$(git diff -- .env.example)" "+MORE=" "git diff of the template is a text diff"
}

# The release that lib.sh names is the one the examples name: the tag in
# the README's update steps and pre-commit example, the rev of the
# manifest's example, and the newest heading of CHANGELOG.md (below
# "## Unreleased", if there is one). A copy that a release missed sends
# users to the tag before it.
test_examples_name_the_version_of_lib_sh() {
	local version check file prefix tags changelog heading ci_tag
	version="$(sed -n 's/^SGF_VERSION="\(.*\)"$/\1/p' "${SGF_TOOL_DIR}/lib.sh")"
	[[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "SGF_VERSION in lib.sh: [${version}]"

	for check in "README.md:checkout " "README.md:verify-tag " "README.md:sops-git-filters " "README.md:rev: " ".pre-commit-hooks.yaml:rev: "; do
		file="${check%%:*}"
		prefix="${check#*:}"
		# The whole word after the prefix: v4.0.1-rc1 is another tag.
		tags="$(grep -Eo -- "${prefix}v[^[:space:]\"']+" "${SGF_TOOL_DIR}/${file}" | sed "s/^${prefix}//" | sort -u)"
		assert_eq "${tags}" "v${version}" "the tags that ${file} names after '${prefix}'"
	done

	# The README's examples of the guard in CI name the action, which came
	# with v4.1.0: before that release they name v4.1.0.
	ci_tag="v${version}"
	case "${version}" in
	[0-3].* | 4.0.*) ci_tag=v4.1.0 ;;
	esac
	for prefix in "sops-git-filters@" "--branch "; do
		tags="$(grep -Eo -- "${prefix}v[^[:space:]\"']+" "${SGF_TOOL_DIR}/README.md" | sed "s/^${prefix}//" | sort -u)"
		assert_eq "${tags}" "${ci_tag}" "the tags that README.md names after '${prefix}'"
	done

	# The newest section but "## Unreleased": its heading, then its text.
	# CRs come from a checkout with core.autocrlf=true (Git for Windows).
	changelog="$(tr -d '\r' <"${SGF_TOOL_DIR}/CHANGELOG.md" | awk '
		/^## / && $0 != "## Unreleased" { n++ }
		n == 1')"
	heading="${changelog%%$'\n'*}"
	[[ "${heading}" == "## v${version} — "[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] ]] ||
		fail "the newest release heading of CHANGELOG.md: expected [## v${version} — <date>], got [${heading}]"
	assert_contains "${changelog}" "...v${version})" "the compare link under ${heading}"
}
