#!/usr/bin/env bash
# The key services a clone may contact (the git setting
# sops-git-filters.allow): a document that names one outside the list
# never reaches sops.
# shellcheck disable=SC2154  # set by tests/run.sh, tests/lib.sh and tests/test_lib.sh (ENC, sops_doc, load_lib, is, is_not)

ALLOW_KEY=sops-git-filters.allow

# Names that lead nowhere. No test here lets sops ask a key service: a
# stand-in fails the test when it is started for one, and .invalid never
# resolves (RFC 2606).
KMS_ARN='arn:aws:kms:eu-central-1:111111111111:key/00000000-0000-0000-0000-000000000000'
KMS_ROLE='arn:aws:iam::111111111111:role/sops'
OTHER_KMS_ARN='arn:aws:kms:eu-central-1:999999999999:key/00000000-0000-0000-0000-000000000000'
GCP_KEY='projects/p/locations/global/keyRings/r/cryptoKeys/k'
HC_KEY='eu-west-101:00000000-0000-0000-0000-000000000000'
AZURE_URL='https://v.vault.azure.invalid'
VAULT='https://vault.mallory.invalid:8200'

# Every kind of key entry that makes sops contact a key service.
KEY_TYPES="kms kms_role gcp_kms hckms azure_kv hc_vault"

# key_list <type> : one hand-written key entry of that type, as a list
# inside "sops" of a json-format document
key_list() {
	case "$1" in
	kms) printf '"kms": [{"arn": "%s", "created_at": "2026-01-01T00:00:00Z", "enc": "AQICAHh", "aws_profile": ""}]' "${KMS_ARN}" ;;
	kms_role) printf '"kms": [{"arn": "%s", "role": "%s", "context": {"Env": "prod"}, "created_at": "2026-01-01T00:00:00Z", "enc": "AQICAHh", "aws_profile": "other"}]' "${KMS_ARN}" "${KMS_ROLE}" ;;
	gcp_kms) printf '"gcp_kms": [{"resource_id": "%s", "created_at": "2026-01-01T00:00:00Z", "enc": "CiQA"}]' "${GCP_KEY}" ;;
	hckms) printf '"hckms": [{"key_id": "%s", "created_at": "2026-01-01T00:00:00Z", "enc": "AgAA"}]' "${HC_KEY}" ;;
	azure_kv) printf '"azure_kv": [{"vault_url": "%s", "name": "k", "version": "1", "created_at": "2026-01-01T00:00:00Z", "enc": "abc"}]' "${AZURE_URL}" ;;
	hc_vault) printf '"hc_vault": [{"vault_address": "%s", "engine_path": "transit", "key_name": "k", "created_at": "2026-01-01T00:00:00Z", "enc": "vault:v1:abc"}]' "${VAULT}" ;;
	esac
}

# key_lines <type> : the same entry as the lines of a dotenv-format document
key_lines() {
	case "$1" in
	kms) printf 'sops_kms__list_0__map_arn=%s\nsops_kms__list_0__map_aws_profile=\nsops_kms__list_0__map_created_at=2026-01-01T00:00:00Z\nsops_kms__list_0__map_enc=AQICAHh\n' "${KMS_ARN}" ;;
	kms_role) printf 'sops_kms__list_0__map_arn=%s\nsops_kms__list_0__map_aws_profile=other\nsops_kms__list_0__map_context__map_Env=prod\nsops_kms__list_0__map_created_at=2026-01-01T00:00:00Z\nsops_kms__list_0__map_enc=AQICAHh\nsops_kms__list_0__map_role=%s\n' "${KMS_ARN}" "${KMS_ROLE}" ;;
	gcp_kms) printf 'sops_gcp_kms__list_0__map_created_at=2026-01-01T00:00:00Z\nsops_gcp_kms__list_0__map_enc=CiQA\nsops_gcp_kms__list_0__map_resource_id=%s\n' "${GCP_KEY}" ;;
	hckms) printf 'sops_hckms__list_0__map_created_at=2026-01-01T00:00:00Z\nsops_hckms__list_0__map_enc=AgAA\nsops_hckms__list_0__map_key_id=%s\n' "${HC_KEY}" ;;
	azure_kv) printf 'sops_azure_kv__list_0__map_created_at=2026-01-01T00:00:00Z\nsops_azure_kv__list_0__map_enc=abc\nsops_azure_kv__list_0__map_name=k\nsops_azure_kv__list_0__map_vault_url=%s\nsops_azure_kv__list_0__map_version=1\n' "${AZURE_URL}" ;;
	hc_vault) printf 'sops_hc_vault__list_0__map_created_at=2026-01-01T00:00:00Z\nsops_hc_vault__list_0__map_enc=vault:v1:abc\nsops_hc_vault__list_0__map_engine_path=transit\nsops_hc_vault__list_0__map_key_name=k\nsops_hc_vault__list_0__map_vault_address=%s\n' "${VAULT}" ;;
	esac
}

# service_line <type> : the value of the list that allows that entry
service_line() {
	case "$1" in
	kms) printf 'kms %s\n' "${KMS_ARN}" ;;
	kms_role) printf 'kms %s %s\n' "${KMS_ARN}" "${KMS_ROLE}" ;;
	gcp_kms) printf 'gcp_kms %s\n' "${GCP_KEY}" ;;
	hckms) printf 'hckms %s\n' "${HC_KEY}" ;;
	azure_kv) printf 'azure_kv %s\n' "${AZURE_URL}" ;;
	hc_vault) printf 'hc_vault %s\n' "${VAULT}" ;;
	esac
}

# foreign_doc <type> [json|dotenv] : a complete SOPS document, written by
# hand, with an age key and one key entry of that type. Nothing can
# decrypt it, and nothing may try.
foreign_doc() {
	if [[ "${2:-json}" == "dotenv" ]]; then
		printf 'A=%s\nsops_age__list_0__map_enc=x\nsops_age__list_0__map_recipient=age1qqqq\n' "${ENC}"
		key_lines "$1"
		printf 'sops_lastmodified=2026-01-01T00:00:00Z\nsops_mac=%s\nsops_version=3.13.3\n' "${ENC}"
	else
		sops_doc "$(key_list "$1")"', "age": [{"enc": "x", "recipient": "age1qqqq"}], "lastmodified": "2026-01-01T00:00:00Z", "mac": "'"${ENC}"'", "version": "3.13.3"'
	fi
}

# with_kms_key <ARN> [<role>]   (json-format SOPS document on stdin)
# The same document with one more key entry, an AWS KMS key: what a
# teammate who can use that key would have stored. sops still decrypts it
# with the age key, which it tries first, and asks AWS nothing.
with_kms_key() {
	local role=""
	[[ -z "${2:-}" ]] || role="$(printf '\n\t\t\t\t"role": "%s",' "$2")"
	SGF_ENTRY="$(printf '\t\t"kms": [\n\t\t\t{\n\t\t\t\t"arn": "%s",%s\n\t\t\t\t"created_at": "2026-01-01T00:00:00Z",\n\t\t\t\t"enc": "AQICAHh",\n\t\t\t\t"aws_profile": ""\n\t\t\t}\n\t\t],' "$1" "${role}")" \
		awk '{ print; line = $0; sub(/\r$/, "", line) } line == "\t\"sops\": {" { print ENVIRON["SGF_ENTRY"]; added = 1 } END { exit !added }'
}

# commit_blob <path> <message>   (document on stdin) : commit the
# document as the stored version of <path>, as it is, through no filter.
# The working tree is not touched.
commit_blob() {
	local oid
	oid="$(git hash-object -w --stdin)"
	git update-index --add --cacheinfo "100644,${oid},$1"
	git commit -q -m "$2"
}

# set_list [<value>...] : the list of this clone, exactly these values
set_list() {
	local value
	git config --local --unset-all "${ALLOW_KEY}" 2>/dev/null || true
	for value in "$@"; do
		git config --local --add "${ALLOW_KEY}" "${value}"
	done
}

the_list() {
	git config --local --get-all "${ALLOW_KEY}" || true
}

# never_sops : a stand-in sops that must not be started for a document.
# It answers --version (install.sh asks), and for anything else writes
# what it was started with into SGF_SOPS_STARTED, with the Vault
# addresses it was told to keep to, and fails.
# watching_sops : the same record, and then the real sops does the work.
# without_sops / watched <command...> : `run` the command with that
# stand-in first on PATH; the record is ../sops-started.
never_sops() {
	stub "${PWD}/../never-sops" sops <<'STUB'
case " $* " in
*" --version "*) exec "${REAL}" "$@" ;;
esac
printf 'started: %s [SOPS_HC_VAULT_ALLOWLIST=%s]\n' "$*" "${SOPS_HC_VAULT_ALLOWLIST-unset}" >>"${SGF_SOPS_STARTED}"
echo "stand-in sops: started with: $*" >&2
exit 97
STUB
	: >../sops-started
}

watching_sops() {
	stub "${PWD}/../watching-sops" sops <<'STUB'
case " $* " in
*" --version "*) ;;
*) printf 'started: %s [SOPS_HC_VAULT_ALLOWLIST=%s]\n' "$*" "${SOPS_HC_VAULT_ALLOWLIST-unset}" >>"${SGF_SOPS_STARTED}" ;;
esac
exec "${REAL}" "$@"
STUB
	: >../sops-started
}

without_sops() {
	run env SGF_SOPS_STARTED="${PWD}/../sops-started" PATH="${PWD}/../never-sops:${PATH}" "$@"
}

watched() {
	run env SGF_SOPS_STARTED="${PWD}/../sops-started" PATH="${PWD}/../watching-sops:${PATH}" "$@"
}

sops_was_not_started() { # [what]
	assert_eq "$(cat ../sops-started)" "" "what sops was started with${1:+ ($1)}"
}

sops_was_started() { # [what]
	assert_contains "$(cat ../sops-started)" "started: " "what sops was started with${1:+ ($1)}"
}

# refusal_names <service line> <what> : the output of the last `run`
# names the key service and prints the git config line that allows it
refusal_names() {
	assert_contains "${OUT}" "    $1"$'\n' "$2: the key service"
	assert_contains "${OUT}" "git config --local --add ${ALLOW_KEY} '$1'"$'\n' "$2: the line that allows it"
}

# ── lib.sh: which key services a document names ────
test_allow_doc_services_of_every_key_type() {
	load_lib
	local type format doc want
	for type in ${KEY_TYPES}; do
		for format in json dotenv; do
			doc="$(foreign_doc "${type}" "${format}")"
			is sgf_is_sops_doc "${format}" "${doc}"$'\n'
			assert_eq "$(printf '%s\n' "${doc}" | sgf_doc_services "${format}")" "$(service_line "${type}")" \
				"key service of a ${format} document with a ${type} entry"
		done
	done

	# age and PGP keys are used on this machine: no line.
	doc="$(sops_doc '"age": [{"enc": "x", "recipient": "age1qqqq"}], "pgp": [{"created_at": "t", "enc": "x", "fp": "ABCDEF"}], "mac": "'"${ENC}"'", "version": "3.13.3"')"
	assert_eq "$(printf '%s\n' "${doc}" | sgf_doc_services json)" "" "key services of a json document with age and PGP keys"
	assert_eq "$(printf 'A=%s\nsops_age__list_0__map_recipient=age1qqqq\nsops_pgp__list_0__map_fp=ABCDEF\nsops_mac=%s\nsops_version=3.13.3\n' "${ENC}" "${ENC}" | sgf_doc_services dotenv)" \
		"" "key services of a dotenv document with age and PGP keys"
	assert_eq "$(printf 'A=1\n# a comment\n' | sgf_doc_services dotenv)" "" "key services of a plaintext dotenv file"

	# Every entry counts, each service once: in the lists of "sops" ...
	doc="$(sops_doc "$(key_list kms)"', '"$(key_list hc_vault)"', '"$(key_list gcp_kms)"', "age": [{"enc": "x", "recipient": "age1qqqq"}], "mac": "'"${ENC}"'", "version": "3.13.3"')"
	want="$(service_line kms)"$'\n'"$(service_line hc_vault)"$'\n'"$(service_line gcp_kms)"
	assert_eq "$(printf '%s\n' "${doc}" | sgf_doc_services json)" "${want}" "key services of a json document with three lists"
	doc="$(key_lines kms)"$'\n'"$(key_lines hc_vault)"$'\n'"$(key_lines gcp_kms)"
	assert_eq "$(printf '%s\n' "${doc}" | sgf_doc_services dotenv)" "${want}" "key services of a dotenv document with three lists"
	# ... and in key groups, in every group.
	doc="$(sops_doc '"key_groups": [{'"$(key_list hc_vault)"', "age": []}, {'"$(key_list kms)"', '"$(key_list gcp_kms)"'}, {'"$(key_list kms)"'}], "mac": "'"${ENC}"'", "shamir_threshold": 2, "version": "3.13.3"')"
	want="$(service_line hc_vault)"$'\n'"$(service_line kms)"$'\n'"$(service_line gcp_kms)"
	assert_eq "$(printf '%s\n' "${doc}" | sgf_doc_services json)" "${want}" "key services of a json document with key groups"
	doc="$(key_lines hc_vault | sed 's/^sops_/sops_key_groups__list_0__map_/')"$'\n'"$(key_lines kms | sed 's/^sops_/sops_key_groups__list_1__map_/')"$'\n'"$(key_lines gcp_kms | sed 's/^sops_/sops_key_groups__list_1__map_/')"$'\n'"$(key_lines kms | sed 's/^sops_/sops_key_groups__list_2__map_/')"
	assert_eq "$(printf '%s\n' "${doc}" | sgf_doc_services dotenv)" "${want}" "key services of a dotenv document with key groups"

	# Keys in both places: sops reads only the lists of "sops" then, and
	# never writes such a document. The check must not pass it on the
	# strength of the lists alone: it names the entries of the key groups
	# too, or it does not read the document at all. Either way sops is not
	# started while one of them is off the list.
	local rc
	SGF_ALLOW="$(service_line kms)"
	rc=0
	sgf_services_refused json "$(sops_doc "$(key_list kms)"', "key_groups": [{'"$(key_list hc_vault)"'}], "mac": "'"${ENC}"'", "version": "3.13.3"')" >/dev/null || rc=$?
	assert_ne "${rc}" "0" "status for a json document with an allowed key in the list and another in key_groups"
	rc=0
	sgf_services_refused json "$(sops_doc '"key_groups": [{'"$(key_list kms)"'}], '"$(key_list hc_vault)"', "mac": "'"${ENC}"'", "version": "3.13.3"')" >/dev/null || rc=$?
	assert_ne "${rc}" "0" "status for a json document with an allowed key in key_groups and another in the list"
	rc=0
	sgf_services_refused dotenv "$(key_lines kms)"$'\n'"$(key_lines hc_vault | sed 's/^sops_/sops_key_groups__list_0__map_/')" >/dev/null || rc=$?
	assert_ne "${rc}" "0" "status for a dotenv document with an allowed key in the list and another in key_groups"
	rc=0
	sgf_services_refused dotenv "$(key_lines kms | sed 's/^sops_/sops_key_groups__list_0__map_/')"$'\n'"$(key_lines hc_vault)" >/dev/null || rc=$?
	assert_ne "${rc}" "0" "status for a dotenv document with an allowed key in key_groups and another in the list"
	# Each half alone, with its key service on the list, passes.
	is sgf_services_refused json "$(sops_doc "$(key_list kms)"', "mac": "'"${ENC}"'", "version": "3.13.3"')"
	is sgf_services_refused json "$(sops_doc '"key_groups": [{'"$(key_list kms)"'}], "mac": "'"${ENC}"'", "version": "3.13.3"')"
	is sgf_services_refused dotenv "$(key_lines kms)"
	is sgf_services_refused dotenv "$(key_lines kms | sed 's/^sops_/sops_key_groups__list_0__map_/')"
	SGF_ALLOW=""

	# json that is not a SOPS document: no list, and a failure. sops must
	# not be started on it.
	is_not sgf_doc_services json <<<'{"data": "", "sops": {"kms": [{"arn": "a", "x": "y"}]}}'
	is_not sgf_doc_services json <<<'A=1'
	assert_eq "$(sgf_doc_services json <<<'{"data": "", "sops": {"KMS": [{"arn": "a"}], "mac": "'"${ENC}"'", "version": "3"}}' || true)" "" "a key type in upper case"
}

# What cannot be compared to the letter is never allowed: sops reads an
# escape, an index or a field name in more than one spelling.
test_allow_doc_services_names_what_it_cannot_compare() {
	load_lib
	local name doc
	# One entry each. In json the name is what stands between the quotes.
	# shellcheck disable=SC2016  # the text of a name, never run
	for name in 'arn:aws:kms:eu-central-1:111111111111:key/a\u0062' 'arn:aws:kms:eu-central-1:111111111111:key/a\\b' \
		'arn with a space' 'arn$(id)' "arn'quote" 'arn*' 'arn;x' ''; do
		doc="$(sops_doc '"kms": [{"arn": "'"${name}"'", "enc": "x"}], "mac": "'"${ENC}"'", "version": "3.13.3"')"
		assert_eq "$(printf '%s\n' "${doc}" | sgf_doc_services json)" "? kms" "a json kms entry with the arn [${name}]"
	done
	for name in 'https://vault.invalid/a b' 'https://vault.invalid/\u002e' 'https://vault.invalid?x=1'; do
		doc="$(sops_doc '"hc_vault": [{"vault_address": "'"${name}"'", "engine_path": "t", "key_name": "k", "enc": "x"}], "mac": "'"${ENC}"'", "version": "3.13.3"')"
		assert_eq "$(printf '%s\n' "${doc}" | sgf_doc_services json)" "? hc_vault" "a json hc_vault entry with the address [${name}]"
	done
	# A role that cannot be compared, a field that is no string, no name.
	doc="$(sops_doc '"kms": [{"arn": "'"${KMS_ARN}"'", "role": "a role", "enc": "x"}], "mac": "'"${ENC}"'", "version": "3.13.3"')"
	assert_eq "$(printf '%s\n' "${doc}" | sgf_doc_services json)" "? kms" "a role with a space"
	doc="$(sops_doc '"kms": [{"arn": "'"${KMS_ARN}"'", "role": 5, "enc": "x"}], "mac": "'"${ENC}"'", "version": "3.13.3"')"
	assert_eq "$(printf '%s\n' "${doc}" | sgf_doc_services json)" "? kms" "a role that is a number"
	doc="$(sops_doc '"kms": [{"arn": null, "enc": "x"}], "gcp_kms": [{"enc": "x"}], "mac": "'"${ENC}"'", "version": "3.13.3"')"
	assert_eq "$(printf '%s\n' "${doc}" | sgf_doc_services json)" $'? kms\n? gcp_kms' "entries without a name"
	# An empty role is no role, as for sops.
	doc="$(sops_doc '"kms": [{"arn": "'"${KMS_ARN}"'", "role": "", "enc": "x"}], "mac": "'"${ENC}"'", "version": "3.13.3"')"
	assert_eq "$(printf '%s\n' "${doc}" | sgf_doc_services json)" "kms ${KMS_ARN}" "an empty role"
	# What an address may hold.
	doc="$(sops_doc '"hc_vault": [{"vault_address": "http://[::1]:8200/prefix", "engine_path": "t", "key_name": "k", "enc": "x"}], "mac": "'"${ENC}"'", "version": "3.13.3"')"
	assert_eq "$(printf '%s\n' "${doc}" | sgf_doc_services json)" "hc_vault http://[::1]:8200/prefix" "an IPv6 address with a path"

	# dotenv: the value as it stands, a CR at its end included.
	assert_eq "$(printf 'sops_kms__list_0__map_arn=%s\\nx\n' "${KMS_ARN}" | sgf_doc_services dotenv)" "? kms" "a dotenv arn with an escaped newline"
	# A CR: not every awk shows it to its program (the one of Git for
	# Windows drops it before an LF), so bash marks it first (sgf_services).
	assert_eq "$(sgf_services dotenv "$(printf 'sops_kms__list_0__map_arn=%s\r\nsops_mac=%s\r\n' "${KMS_ARN}" "${ENC}")")" "? kms" "a dotenv arn with a CR"
	assert_eq "$(sgf_services dotenv "$(printf 'sops_kms__list_0__map_arn\r=%s\n' "${KMS_ARN}")")" "? metadata" "a dotenv key with a CR"
	assert_eq "$(sgf_services dotenv "$(printf 'sops_age__list_0__map_recipient=age1qqqq\r\nsops_mac=%s\r\n' "${ENC}")")" "" "a dotenv document with age keys and CR LF line ends"
	# In json a CR between two values is white space, for sops too.
	local lf=$'\n' crlf=$'\r\n'
	doc="$(foreign_doc kms)"
	assert_eq "$(sgf_services json "${doc//${lf}/${crlf}}")" "$(service_line kms)" "a json document with CR LF line ends"
	assert_eq "$(printf 'sops_kms__list_0__map_role=%s\n' "${KMS_ROLE}" | sgf_doc_services dotenv)" "? kms" "a dotenv kms entry with a role and no arn"
	# sops_ lines that sops does not write as they stand.
	local line
	for line in "sops_KMS__list_0__map_arn=${KMS_ARN}" "sops_kms__list_0__map_ARN=${KMS_ARN}" \
		"sops_kms__list_00__map_role=${KMS_ROLE}" "sops_kms__list_+0__map_arn=${KMS_ARN}" \
		"sops_key_groups__list_01__map_kms__list_0__map_arn=${KMS_ARN}" "sops_kms__list_0__map_arn__map_x=${KMS_ARN}" \
		"sops_kms__list_0__map_context__list_0=${ENC}" "sops_hc_vault__list_0__map_context__map_a=x" \
		"sops_kms__map_arn=${KMS_ARN}" "sops___map_kms__list_0__map_arn=${KMS_ARN}" "sops_anything=${ENC}" "sops_kms__list_0__map_arn"; do
		assert_eq "$(printf 'sops_mac=%s\n%s\n' "${ENC}" "${line}" | sgf_doc_services dotenv)" "? metadata" "the dotenv line [${line}]"
	done
	# The form of an ARN. sops finds the region with a pattern that takes
	# everything up to the last ":<digits>:key/": in the first name its
	# region is "eu-central-1:111111111111:@127.0.0.1:9/x", and a value of
	# the list that ends in "*" after the account would allow that name.
	local arn
	for arn in 'arn:aws:kms:eu-central-1:111111111111:@127.0.0.1:9/x:1:key/k' 'arn:aws:kms:eu-central-1:111111111111:key/a:b' \
		'arn:aws:kms::111111111111:key/a' 'arn:aws:kms:eu-central-1:account:key/a' 'arn:aws:kms:EU-central-1:111111111111:key/a' \
		'arn:aws:iam::111111111111:role/sops' 'aws:kms:eu-central-1:111111111111:key/a' 'arn:aws:kms:eu-central-1:111111111111:key/'; do
		assert_eq "$(printf 'sops_kms__list_0__map_arn=%s\n' "${arn}" | sgf_doc_services dotenv)" "? kms" "the dotenv arn [${arn}]"
		assert_eq "$(sops_doc '"kms": [{"arn": "'"${arn}"'", "enc": "x"}], "mac": "'"${ENC}"'", "version": "3.13.3"' | sgf_doc_services json)" "? kms" "the json arn [${arn}]"
	done
	for arn in 'arn:aws:kms:eu-central-1:111111111111:alias/prod_1/eu' 'arn:aws-us-gov:kms:us-gov-west-1:111111111111:key/mrk-0123456789abcdef' 'arn:aws-cn:kms:cn-north-1:111111111111:key/a'; do
		assert_eq "$(printf 'sops_kms__list_0__map_arn=%s\n' "${arn}" | sgf_doc_services dotenv)" "kms ${arn}" "the dotenv arn [${arn}]"
	done
	for arn in 'arn:aws:iam:eu-central-1:111111111111:role/sops' 'arn:aws:sts::111111111111:assumed-role/sops/x' 'arn:aws:iam::111111111111:user/sops' 'sops'; do
		assert_eq "$(printf 'sops_kms__list_0__map_arn=%s\nsops_kms__list_0__map_role=%s\n' "${KMS_ARN}" "${arn}" | sgf_doc_services dotenv)" "? kms" "the role [${arn}]"
	done
	assert_eq "$(printf 'sops_kms__list_0__map_arn=%s\nsops_kms__list_0__map_role=%s\n' "${KMS_ARN}" 'arn:aws:iam::111111111111:role/path/My.Role+a=b,c@d_e-f' | sgf_doc_services dotenv)" \
		"kms ${KMS_ARN} arn:aws:iam::111111111111:role/path/My.Role+a=b,c@d_e-f" "a role with a path"

	# A control character: sops writes none, and what an awk does with one
	# (the end of the file, say) is not known for every awk. Looked for in
	# bash, before awk reads anything.
	local oct
	# shellcheck disable=SC2059  # the format is the escape of one byte
	for oct in 001 010 013 014 016 032 033 037 177; do
		assert_eq "$(sgf_services dotenv "$(printf "A=%s\nsops_mac=%s\n\\${oct}\n%s" "${ENC}" "${ENC}" "$(key_lines hc_vault)")")" "? bytes" "a dotenv document with the byte ${oct}"
		assert_eq "$(sgf_services json "$(printf "\\${oct}")$(foreign_doc hc_vault)")" "? bytes" "a json document with the byte ${oct}"
	done
	# Tab, and bytes above 127 (a name in UTF-8 in a KMS context), are none.
	local high
	high="$(printf '\303\266')"
	doc="$(foreign_doc kms_role)"
	assert_eq "$(sgf_services json "${doc/prod/pr${high}d}")" "$(service_line kms_role)" "a json document with a byte above 127"
	assert_eq "$(sgf_services dotenv "$(printf 'A\tB=%s\n%s' "${ENC}" "$(key_lines gcp_kms)")")" "$(service_line gcp_kms)" "a dotenv document with a tab"

	# The same key twice: sops fails on it (3.12 read the last one).
	assert_eq "$(printf 'sops_kms__list_0__map_arn=%s\nsops_kms__list_0__map_arn=%s\n' "${KMS_ARN}" "${OTHER_KMS_ARN}" | sgf_doc_services dotenv)" \
		$'? metadata\n'"kms ${KMS_ARN}" "a dotenv key that appears twice"
}

# ── lib.sh: what a value of the list allows ────
# allowed <service line> / refused <service line> : with the list in SGF_ALLOW
allowed() { sgf_service_allowed "$1" || fail "expected allowed: [$1] by [${SGF_ALLOW}]"; }
refused() { ! sgf_service_allowed "$1" || fail "expected refused: [$1] by [${SGF_ALLOW}]"; }

test_allow_matching_rules() {
	load_lib
	local type

	# No list, and a list that says "none": nothing but age and PGP keys,
	# which never get here.
	for SGF_ALLOW in "" "none"; do
		for type in ${KEY_TYPES}; do
			refused "$(service_line "${type}")"
		done
	done

	# The exact name, character for character.
	for type in ${KEY_TYPES}; do
		SGF_ALLOW="none"$'\n'"$(service_line "${type}")"
		allowed "$(service_line "${type}")"
	done
	SGF_ALLOW="kms ${KMS_ARN}"
	refused "kms ${OTHER_KMS_ARN}"
	refused "kms ${KMS_ARN}0"
	refused "kms ${KMS_ARN%0}"
	refused "kms ARN:AWS:KMS:eu-central-1:111111111111:key/00000000-0000-0000-0000-000000000000"
	refused "gcp_kms ${KMS_ARN}"

	# "*" at the end: any rest. Nowhere else.
	SGF_ALLOW='kms arn:aws:kms:eu-central-1:111111111111:*'
	allowed "kms ${KMS_ARN}"
	allowed "kms arn:aws:kms:eu-central-1:111111111111:alias/prod"
	refused "kms ${OTHER_KMS_ARN}"
	refused "kms arn:aws:kms:us-east-1:111111111111:key/a"
	SGF_ALLOW='kms arn:aws:kms:*:111111111111:key/a'
	refused "kms arn:aws:kms:us-east-1:111111111111:key/a"
	SGF_ALLOW='gcp_kms projects/p/*'
	allowed "gcp_kms ${GCP_KEY}"
	refused "gcp_kms projects/p2/locations/global/keyRings/r/cryptoKeys/k"
	SGF_ALLOW='hckms eu-west-101:*'
	allowed "hckms ${HC_KEY}"
	refused "hckms eu-west-102:00000000-0000-0000-0000-000000000000"
	SGF_ALLOW='kms *'
	allowed "kms ${OTHER_KMS_ARN}"
	refused "kms ${KMS_ARN} ${KMS_ROLE}"
	refused "hc_vault ${VAULT}"

	# A name that sops reads another way than its fields say never gets as
	# far as the list: with the value above it would match.
	SGF_ALLOW='kms arn:aws:kms:eu-central-1:111111111111:*'
	assert_eq "$(sgf_services_refused dotenv 'sops_kms__list_0__map_arn=arn:aws:kms:eu-central-1:111111111111:@127.0.0.1:9/x:1:key/k' || true)" "? kms" "an ARN with a second account field"
	assert_eq "$(sgf_services_refused dotenv "sops_kms__list_0__map_arn=${KMS_ARN}" || true)" "" "an ARN of that account"

	# A role: only a value that names it, and that value allows no entry
	# without a role.
	SGF_ALLOW="kms ${KMS_ARN}"
	refused "kms ${KMS_ARN} ${KMS_ROLE}"
	SGF_ALLOW="kms ${KMS_ARN} ${KMS_ROLE}"
	allowed "kms ${KMS_ARN} ${KMS_ROLE}"
	refused "kms ${KMS_ARN}"
	refused "kms ${KMS_ARN} arn:aws:iam::999999999999:role/sops"
	refused "kms ${OTHER_KMS_ARN} ${KMS_ROLE}"
	SGF_ALLOW='kms arn:aws:kms:eu-central-1:111111111111:* arn:aws:iam::111111111111:role/*'
	allowed "kms ${KMS_ARN} ${KMS_ROLE}"
	refused "kms ${KMS_ARN} arn:aws:iam::999999999999:role/sops"
	refused "kms ${KMS_ARN}"

	# An address is compared whole: the start of a host name is the start
	# of other hosts, and "*" means nothing in it.
	SGF_ALLOW="hc_vault https://vault.example.invalid"
	allowed "hc_vault https://vault.example.invalid"
	refused "hc_vault https://vault.example.invalid.mallory.invalid"
	refused "hc_vault https://vault.example.invalid:8200"
	refused "hc_vault https://vault.example.invalid/"
	refused "hc_vault https://vault.example.invalid@mallory.invalid"
	refused "hc_vault http://vault.example.invalid"
	refused "hc_vault HTTPS://VAULT.EXAMPLE.INVALID"
	refused "azure_kv https://vault.example.invalid"
	SGF_ALLOW='hc_vault https://vault.example.invalid*'
	refused "hc_vault https://vault.example.invalid.mallory.invalid"
	refused "hc_vault https://vault.example.invalid"
	SGF_ALLOW='hc_vault *'$'\n''azure_kv *'
	refused "hc_vault ${VAULT}"
	refused "azure_kv ${AZURE_URL}"
	SGF_ALLOW="azure_kv ${AZURE_URL}"
	allowed "azure_kv ${AZURE_URL}"
	refused "azure_kv ${AZURE_URL}.mallory.invalid"

	# What cannot be compared is never allowed, and a value that does not
	# read as one allows nothing.
	SGF_ALLOW='kms *'$'\n''kms * *'$'\n''? kms'$'\n''?'$'\n''*'
	refused "? kms"
	refused "? metadata"
	SGF_ALLOW="kms"$'\n'"kms ${KMS_ARN} ${KMS_ROLE} more"$'\n'"${KMS_ARN}"$'\n'"all"$'\n'"any kms"
	refused "kms ${KMS_ARN}"
	refused "kms ${KMS_ARN} ${KMS_ROLE}"
}

# The decision takes the lines of a document's key services apart with
# bash alone. Read from a here-string, they would need a temporary file
# (bash before 5.1), and bash skips a loop whose input it cannot make (a
# full disk, no directory to write to): no line would be refused, and
# sops would be started on any document.
test_allow_the_decision_needs_no_temporary_file() {
	load_lib
	assert_not_contains "$(declare -f sgf_services_refused)" "<<<" "the body of sgf_services_refused"
	# Several lines, with and without a newline at the end.
	SGF_ALLOW="kms ${KMS_ARN}"
	assert_eq "$(sgf_services_refused dotenv "$(key_lines kms)"$'\n'"$(key_lines hc_vault)"$'\n'"$(key_lines gcp_kms)" || true)" \
		"$(service_line hc_vault)"$'\n'"$(service_line gcp_kms)" "the lines refused, of three"
	assert_eq "$(sgf_services_refused dotenv "$(key_lines gcp_kms)"$'\n\n' || true)" "$(service_line gcp_kms)" "the line refused, of one"
	is sgf_services_refused dotenv "$(key_lines kms)"$'\n'
	SGF_ALLOW=""
}

# The list as git gives it: every value of the setting, from the config
# of the clone and from the user's own. "any" switches the check off.
test_allow_load_reads_the_setting() {
	load_lib
	new_repo repo
	assert_eq "$(the_list)" "none" "the list install.sh wrote for a repository with age keys"

	local doc
	doc="$(foreign_doc hc_vault)"
	sgf_allow_load
	assert_eq "${SGF_ALLOW_ANY}" "" "any, with the list of install.sh"
	assert_eq "$(sgf_services_refused json "${doc}" || true)" "hc_vault ${VAULT}" "what is refused"
	assert_eq "${SOPS_HC_VAULT_ALLOWLIST}" "none" "the Vault addresses sops is held to"

	# A value in the user's own config counts for every clone.
	git config --global --add "${ALLOW_KEY}" "hc_vault ${VAULT}"
	sgf_allow_load
	git config --global --unset-all "${ALLOW_KEY}"
	assert_eq "$(sgf_services_refused json "${doc}" || true)" "" "what is refused, with the address in the user's config"
	assert_eq "${SOPS_HC_VAULT_ALLOWLIST}" "${VAULT}" "the Vault addresses sops is held to"

	set_list "hc_vault https://a.invalid" "kms ${KMS_ARN}" "hc_vault https://b.invalid:8200"
	sgf_allow_load
	assert_eq "${SOPS_HC_VAULT_ALLOWLIST}" "https://a.invalid,https://b.invalid:8200" "two Vault addresses"

	# "any": nothing is looked at, and the variable stays as the caller has it.
	set_list none any
	SOPS_HC_VAULT_ALLOWLIST="mine"
	sgf_allow_load
	assert_eq "${SGF_ALLOW_ANY}" "1" "any"
	assert_eq "${SOPS_HC_VAULT_ALLOWLIST}" "mine" "the variable of the caller"
	is sgf_services_refused json "${doc}"
	is sgf_services_refused json 'not a document'
	is sgf_blob_services_refused json 0000000000000000000000000000000000000000

	# No list at all: as "none".
	set_list
	sgf_allow_load
	assert_eq "${SGF_ALLOW}" "" "no list"
	assert_eq "$(sgf_services_refused json "${doc}" || true)" "hc_vault ${VAULT}" "what is refused without a list"
	# json that is not a SOPS document: status 2, sops must not start.
	local rc=0
	sgf_services_refused json 'A=1' || rc=$?
	assert_eq "${rc}" "2" "status for json that is not a SOPS document"
	# A blob: the same answers, and status 2 for one that cannot be read.
	local oid
	oid="$(printf '%s\n' "${doc}" | git hash-object -w --stdin)"
	assert_eq "$(sgf_blob_services_refused json "${oid}" || true)" "hc_vault ${VAULT}" "what is refused of a blob"
	rc=0
	sgf_blob_services_refused json 0000000000000000000000000000000000000000 || rc=$?
	assert_eq "${rc}" "2" "status for a blob that is not there"

	# sops reads the words "all" and "none" in its variable as settings, and
	# "https://" alone as the start of every address: a value of the list
	# that is no address with a host (or a socket) is not handed over.
	set_list "hc_vault all" "hc_vault none" "hc_vault https://a.invalid" "hc_vault a.invalid" \
		"hc_vault https://" "hc_vault http:" "hc_vault https:///x" "hc_vault unix:///run/vault.sock" "hc_vault unix:///"
	sgf_allow_load
	assert_eq "${SOPS_HC_VAULT_ALLOWLIST}" "https://a.invalid,unix:///run/vault.sock" "the Vault addresses sops is held to, of a list with words"
	set_list "hc_vault all"
	sgf_allow_load
	assert_eq "${SOPS_HC_VAULT_ALLOWLIST}" "none" "the Vault addresses sops is held to, of a list with the word all"
}

# ── The smudge filter ────
# For every key type, in both storage formats: sops is not started, the
# message names the key service and prints the line that allows it; with
# that line in the list sops is started.
test_allow_smudge_starts_sops_only_for_what_the_list_allows() {
	local type format line smudge
	new_repo repo
	never_sops
	smudge="$(installed_dir)/smudge-filter.sh"
	for format in json dotenv; do
		for type in ${KEY_TYPES}; do
			line="$(service_line "${type}")"
			set_list none
			: >../sops-started
			without_sops "${smudge}" "${format}" x.secret <<<"$(foreign_doc "${type}" "${format}")"
			assert_eq "${RC}" "1" "smudge filter exit status for a ${format} document with a ${type} entry"
			assert_contains "${OUT}" "sops smudge filter: x.secret names a key service that this clone does not allow:" "the smudge filter (${format}, ${type})"
			refusal_names "${line}" "the smudge filter (${format}, ${type})"
			assert_contains "${OUT}" "sops was not started" "the smudge filter (${format}, ${type})"
			sops_was_not_started "${format}, ${type}"

			# The line the message printed, pasted.
			eval "$(printf '%s\n' "${OUT}" | grep "git config --local --add ${ALLOW_KEY} ")"
			assert_eq "$(the_list)" "none"$'\n'"${line}" "the list after the printed line ran"
			without_sops "${smudge}" "${format}" x.secret <<<"$(foreign_doc "${type}" "${format}")"
			assert_not_contains "${OUT}" "does not allow" "the smudge filter with the key service allowed (${format}, ${type})"
			sops_was_started "${format}, ${type}, allowed"
		done
	done

	# One key service of two is not enough.
	set_list "$(service_line kms)"
	: >../sops-started
	without_sops "${smudge}" json x.secret <<<"$(sops_doc "$(key_list kms)"', '"$(key_list hc_vault)"', "mac": "'"${ENC}"'", "version": "3.13.3"')"
	assert_eq "${RC}" "1" "smudge filter exit status, one of two key services allowed"
	refusal_names "$(service_line hc_vault)" "one of two"
	assert_not_contains "${OUT}" "'$(service_line kms)'" "the allowed key service is not named"
	sops_was_not_started "one of two"

	# An entry that cannot be compared: refused, and no line to paste.
	without_sops "${smudge}" json x.secret <<<"$(sops_doc '"kms": [{"arn": "arn with a space", "enc": "x"}], "mac": "'"${ENC}"'", "version": "3.13.3"')"
	assert_eq "${RC}" "1" "smudge filter exit status, a name that cannot be compared"
	assert_contains "${OUT}" "a kms entry whose name cannot be compared" "the smudge filter"
	assert_not_contains "${OUT}" "git config --local --add" "no line to paste"
	sops_was_not_started "a name that cannot be compared"

	# A control character (here Ctrl-Z, the end of a file for some programs
	# on Windows) before the entry: refused whatever the list holds.
	set_list none "$(service_line hc_vault)"
	without_sops "${smudge}" dotenv x.secret <<<"$(printf 'A=%s\nsops_age__list_0__map_recipient=age1qqqq\nsops_mac=%s\nsops_version=3.13.3\n\032\n%s' "${ENC}" "${ENC}" "$(key_lines gcp_kms)")"
	assert_eq "${RC}" "1" "smudge filter exit status, a control character"
	assert_contains "${OUT}" "control characters, which sops never writes" "the smudge filter"
	sops_was_not_started "a control character"
	set_list "$(service_line kms)"

	# What is no SOPS document in the json format names keys that cannot
	# be read: sops is not started on it either.
	without_sops "${smudge}" json x.secret <<<'A=1'
	assert_eq "${RC}" "1" "smudge filter exit status for plaintext"
	assert_contains "${OUT}" "cannot decrypt x.secret: sops was not started." "the smudge filter on plaintext"
	assert_contains "${OUT}" "not an encrypted SOPS document" "the smudge filter on plaintext"
	without_sops "${smudge}" json x.secret <<<'{"data": "'"${ENC}"'", "sops": {"hc_vault": [{"vault_address": "'"${VAULT}"'", "new_field": "x"}], "mac": "'"${ENC}"'", "version": "9.9.9"}}'
	assert_eq "${RC}" "1" "smudge filter exit status for a document with a field sops does not write"
	assert_contains "${OUT}" "Found: a field in a key entry that sops does not write: new_field." "the smudge filter says what it found"
	sops_was_not_started "not a document"
}

# The attack this list is for, with the real filters: a branch that was
# only fetched holds a file that names a Vault. No git command makes sops
# ask it.
test_allow_a_fetched_branch_cannot_send_sops_to_its_key_service() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"

	# Someone else's clone, without the filters: their branch adds a
	# managed file that names their Vault.
	git clone -q . ../theirs
	(
		cd ../theirs || exit 1
		git checkout -q -b review-me
		foreign_doc hc_vault >ci.secret
		git add ci.secret
		git commit -q -m "ci settings"
	)
	git fetch -q ../theirs review-me:refs/remotes/theirs/review-me

	local command
	watching_sops
	for command in "diff main theirs/review-me" "log -p -1 theirs/review-me" "show theirs/review-me" \
		"cat-file --filters theirs/review-me:ci.secret" "checkout -q theirs/review-me -- ci.secret" \
		"merge -q theirs/review-me" "checkout -q theirs/review-me"; do
		: >../sops-started
		# shellcheck disable=SC2086  # the words of a git command
		watched git ${command}
		assert_ne "${RC}" "0" "exit status of git ${command}"
		assert_contains "${OUT}" "names a key service that this clone does not allow:" "git ${command}"
		refusal_names "hc_vault ${VAULT}" "git ${command}"
		assert_eq "$(cat ../sops-started)" "" "what sops was started with by git ${command}"
		# Back to main, whatever the command left half-done.
		git merge --abort 2>/dev/null || true
		git checkout -q -f main
		rm -f ci.secret
	done
	assert_eq "$(cat .env)" "A=1" "our secret"
	assert_eq "$(the_list)" "none" "the list"
}

# ── The clean filter ────
# A SOPS document in the working tree that is not the stored version is
# decrypted to check it: not when it names a key service off the list.
test_allow_clean_does_not_decrypt_a_foreign_document() {
	local type format
	for format in json dotenv; do
		new_repo "repo-${format}" "${format}"
		printf 'A=1\n' >.env
		git add .env
		git commit -q -m "add .env"
		never_sops
		for type in ${KEY_TYPES}; do
			foreign_doc "${type}" "${format}" >.env
			: >../sops-started
			without_sops git add .env
			assert_ne "${RC}" "0" "git add of a foreign ${format} document with a ${type} entry"
			assert_contains "${OUT}" "it names a key" "the clean filter (${format}, ${type})"
			assert_contains "${OUT}" "Refusing to decrypt it and to stage it:" "the clean filter (${format}, ${type})"
			refusal_names "$(service_line "${type}")" "the clean filter (${format}, ${type})"
			sops_was_not_started "${format}, ${type}"
		done
		assert_eq "$(git diff --cached --name-only)" "" "nothing staged"
		cd ..
	done
}

# The stored version is decrypted to compare: not when it names a key
# service off the list. With it on the list, the everyday commands work.
test_allow_clean_does_not_decrypt_a_stored_version_off_the_list() {
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	# Stored while the key was on the list, as by the teammate who added it.
	set_list none "kms ${KMS_ARN}"
	stored .env | with_kms_key "${KMS_ARN}" | commit_blob .env "re-keyed for a KMS key"
	set_list none

	never_sops
	printf 'A=2\n' >.env
	without_sops git add .env
	assert_ne "${RC}" "0" "git add while the stored version names a key service off the list"
	assert_contains "${OUT}" "the version of .env that git holds names a key service that this clone does not allow:" "the clean filter"
	refusal_names "kms ${KMS_ARN}" "the clean filter"
	sops_was_not_started
	without_sops git status --porcelain
	sops_was_not_started "git status"

	# Allowed: sops decrypts it with the age key and asks AWS nothing.
	set_list none "kms arn:aws:kms:eu-central-1:111111111111:*"
	run git add .env
	assert_eq "${RC}" "0" "git add with the key service on the list"
	assert_eq "$(plain_of_stored .env)" "A=2" "the staged content"
}

# What sops encrypts gets its keys from .sops.yaml, which is checked only
# through the result: a result that names a key service off the list is
# not staged.
test_allow_clean_does_not_stage_a_result_off_the_list() {
	new_repo repo
	foreign_doc kms >../result.json
	stub "${PWD}/../fake-encrypt" sops <<'STUB'
case " $* " in
*" encrypt "*)
	cat >/dev/null
	cat "${SGF_FAKE_RESULT}"
	exit 0
	;;
esac
exec "${REAL}" "$@"
STUB
	printf 'A=1\n' >.env
	run env SGF_FAKE_RESULT="${PWD}/../result.json" PATH="${PWD}/../fake-encrypt:${PATH}" git add .env
	assert_ne "${RC}" "0" "git add when .sops.yaml gives a key service off the list"
	assert_contains "${OUT}" "ERROR: .sops.yaml gives .env a key service that this clone does not allow. Refusing to stage it:" "the clean filter"
	assert_contains "${OUT}" "           kms ${KMS_ARN}"$'\n' "the key service"
	assert_contains "${OUT}" "git config --local --add ${ALLOW_KEY} 'kms ${KMS_ARN}'" "the line that allows it"
	assert_contains "${OUT}" "sops has already asked it to encrypt" "the clean filter says that sops ran"
	assert_eq "$(git ls-files -- .env)" "" "nothing staged"
	# A Vault in the result: sops itself gives a Vault outside the list no
	# token (the next test), so what gets this far is a path on a server
	# of the list. Compared whole like any address, and not staged.
	foreign_doc hc_vault | swap "${VAULT}" "${VAULT}/team-a" >../result.json
	set_list none "hc_vault ${VAULT}"
	run env SGF_FAKE_RESULT="${PWD}/../result.json" PATH="${PWD}/../fake-encrypt:${PATH}" git add .env
	assert_ne "${RC}" "0" "git add when .sops.yaml gives a path on an allowed Vault"
	assert_contains "${OUT}" "           hc_vault ${VAULT}/team-a"$'\n' "the key service"
	assert_contains "${OUT}" "git config --local --add ${ALLOW_KEY} 'hc_vault ${VAULT}/team-a'" "the line that allows it"
	assert_eq "$(git ls-files -- .env)" "" "nothing staged"
	set_list none
	foreign_doc kms >../result.json

	# Allowed: the same result is staged.
	set_list none "kms ${KMS_ARN}"
	run env SGF_FAKE_RESULT="${PWD}/../result.json" PATH="${PWD}/../fake-encrypt:${PATH}" git add .env
	assert_eq "${RC}" "0" "git add with the key service on the list"
	assert_eq "$(stored .env)" "$(cat ../result.json)" "the staged blob"

	# The list changed in the 10 minutes a result is remembered: it is not
	# handed out again.
	git update-index --force-remove .env
	set_list none
	run env SGF_FAKE_RESULT="${PWD}/../result.json" PATH="${PWD}/../fake-encrypt:${PATH}" git add .env
	assert_ne "${RC}" "0" "git add after the key service left the list"
	assert_not_contains "${OUT}" "reusing its encryption" "the remembered result"
}

# sops keeps to the Vault addresses of the list by
# itself, also for a Vault that .sops.yaml names: the scripts hand them
# over in SOPS_HC_VAULT_ALLOWLIST.
test_allow_sops_is_held_to_the_vault_addresses_of_the_list() {
	load_lib
	new_repo repo
	printf 'A=1\n' >.env
	watching_sops
	watched git add .env
	assert_eq "${RC}" "0" "git add"
	assert_contains "$(cat ../sops-started)" " encrypt " "sops encrypted"
	assert_not_contains "$(grep -v 'SOPS_HC_VAULT_ALLOWLIST=none\]$' ../sops-started || true)" "started" "a start of sops without the list"
	git commit -q -m "add .env"

	set_list none "hc_vault https://a.invalid" "hc_vault https://b.invalid:8200"
	: >../sops-started
	printf 'A=2\n' >.env
	watched git add .env
	assert_eq "${RC}" "0" "git add"
	assert_contains "$(cat ../sops-started)" " decrypt " "sops decrypted"
	assert_not_contains "$(grep -v 'SOPS_HC_VAULT_ALLOWLIST=https://a.invalid,https://b.invalid:8200\]$' ../sops-started || true)" "started" "a start of sops without the two addresses"

	# The real sops: a Vault that only .sops.yaml names is refused before
	# sops connects (nothing listens on port 9 of this machine, and sops
	# does not get that far). The oldest sops this tool accepts does that
	# too: the reason it is the oldest.
	set_list none
	printf 'creation_rules:\n  - hc_vault_transit_uri: http://127.0.0.1:9/v1/transit/keys/k\n' >.sops.yaml
	printf 'B=1\n' >b.secret
	run git add b.secret
	assert_ne "${RC}" "0" "git add when .sops.yaml names a Vault off the list"
	assert_contains "${OUT}" "Allowlist does not allow http://127.0.0.1:9" "the message of sops"
	assert_contains "${OUT}" "git config --local --add ${ALLOW_KEY} 'hc_vault <address>'" "the hint of the clean filter"
	assert_eq "$(git ls-files -- b.secret)" "" "nothing staged"

	# rekey.sh: the same, for the keys .sops.yaml gives a stored file.
	git checkout -q -- .sops.yaml
	git commit -q -m "edit .env"
	printf 'creation_rules:\n  - hc_vault_transit_uri: http://127.0.0.1:9/v1/transit/keys/k\n' >.sops.yaml
	run "${TOOL}/rekey.sh" .env
	assert_eq "${RC}" "1" "rekey.sh exit status when .sops.yaml names a Vault off the list"
	assert_contains "${OUT}" "Allowlist does not allow http://127.0.0.1:9" "the message of sops"
	assert_contains "${OUT}" ".sops.yaml names a Vault that this clone does not allow." "the hint of rekey.sh"
	assert_eq "$(git diff --cached --name-only)" "" "nothing staged"
}

# ── The merge driver ────
test_allow_merge_driver_does_not_decrypt_a_version_off_the_list() {
	local type format driver
	for format in json dotenv; do
		new_repo "repo-${format}" "${format}"
		never_sops
		driver="$(installed_dir)/merge-driver.sh"
		: >../empty
		for type in ${KEY_TYPES}; do
			foreign_doc "${type}" "${format}" >../theirs
			: >../ours
			: >../sops-started
			without_sops "${driver}" ../empty ../ours ../theirs 7 .env
			assert_eq "${RC}" "129" "merge driver exit status (${format}, ${type})"
			assert_contains "${OUT}" "sops merge driver: their version of .env names a key service that this clone does not allow:" "the merge driver (${format}, ${type})"
			refusal_names "$(service_line "${type}")" "the merge driver (${format}, ${type})"
			sops_was_not_started "${format}, ${type}"
			assert_eq "$(cat ../ours)" "" "our version"
		done
		# The common ancestor's and our version are checked the same way.
		foreign_doc hc_vault "${format}" >../base
		without_sops "${driver}" ../base ../ours ../theirs 7 .env
		assert_contains "${OUT}" "the common ancestor's version of .env names a key service" "the merge driver, ancestor (${format})"
		foreign_doc hc_vault "${format}" >../ours
		without_sops "${driver}" ../empty ../ours ../theirs 7 .env
		assert_contains "${OUT}" "our version of .env names a key service" "the merge driver, ours (${format})"
		sops_was_not_started "${format}, ancestor and ours"
		# What is checked is what sops would read: a version with a NUL byte,
		# which a shell variable drops, is refused as it stands.
		: >../ours
		{
			foreign_doc hc_vault "${format}"
			printf '\000'
		} >../theirs
		set_list none "hc_vault ${VAULT}"
		without_sops "${driver}" ../empty ../ours ../theirs 7 .env
		set_list none
		assert_eq "${RC}" "129" "merge driver exit status for a version with a NUL byte (${format})"
		assert_contains "${OUT}" "their version of .env holds NUL bytes: it is not a SOPS document." "the merge driver (${format})"
		sops_was_not_started "${format}, a NUL byte"
		assert_eq "$(ls -d .git/sops-merge.* 2>/dev/null || true)" "" "work directory removed"
		cd ..
	done
}

# ── install.sh ────
# The first run writes the list: the key services the tracked secrets
# name. Later runs keep it and add nothing.
test_allow_install_writes_the_list_once() {
	new_repo origin
	assert_eq "$(the_list)" "none" "the list of a repository without secrets"
	printf 'A=1\n' >.env
	printf 'B=1\n' >b.secret
	git add .env b.secret
	git commit -q -m "two secrets"
	# The clone of the teammate who added the KMS key: it allows it.
	set_list none "kms ${KMS_ARN}" "kms ${KMS_ARN} ${KMS_ROLE}"
	stored .env | with_kms_key "${KMS_ARN}" | commit_blob .env "re-keyed for a KMS key"
	stored b.secret | with_kms_key "${KMS_ARN}" "${KMS_ROLE}" | commit_blob b.secret "re-keyed for a KMS key through a role"
	cd ..

	fresh_clone origin clone
	assert_eq "$(the_list)" "" "the list of a clone before install.sh"
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status"
	assert_contains "${OUT}" "Key services: this clone allows these from now on (${ALLOW_KEY} in .git/config)." "install.sh says what it allowed"
	assert_contains "${OUT}" "  Read from the default branch (origin/main, commit $(git rev-parse origin/main | cut -c1-12))."$'\n' "install.sh says which commit it read"
	assert_contains "${OUT}" "    kms ${KMS_ARN}"$'\n'"    kms ${KMS_ARN} ${KMS_ROLE}"$'\n' "install.sh names the key services"
	assert_eq "$(the_list)" "kms ${KMS_ARN}"$'\n'"kms ${KMS_ARN} ${KMS_ROLE}" "the list"
	assert_eq "$(git config --show-origin --get-all "${ALLOW_KEY}" | grep -c 'file:\.git/config')" "2" "where the list is"
	assert_eq "$(cat .env)" "A=1" ".env, decrypted with the age key"
	assert_eq "$(cat b.secret)" "B=1" "b.secret, decrypted with the age key"
	assert_eq "$(git status --porcelain)" "" "git status"

	# A later run: the list is kept, nothing is said, nothing is added,
	# also when a tracked file names another key service by then.
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "second install.sh exit status"
	assert_not_contains "${OUT}" "Key services:" "the second run"
	foreign_doc hc_vault | commit_blob c.secret "a file that names a Vault"
	foreign_doc hc_vault >c.secret
	watching_sops
	watched "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status with a file off the list"
	assert_eq "$(the_list)" "kms ${KMS_ARN}"$'\n'"kms ${KMS_ARN} ${KMS_ROLE}" "the list after the later runs"
	assert_contains "${OUT}" " KEY SERVICES THIS CLONE DOES NOT ALLOW" "install.sh lists the file"
	assert_contains "${OUT}" "   - c.secret"$'\n' "the file"
	assert_contains "${OUT}" "   hc_vault ${VAULT}"$'\n' "the key service"
	assert_contains "${OUT}" "   git config --local --add ${ALLOW_KEY} 'hc_vault ${VAULT}'"$'\n' "the line that allows it"
	assert_not_contains "$(cat ../sops-started)" "c.secret" "sops was started for c.secret"
	assert_eq "$(cat c.secret)" "$(foreign_doc hc_vault)" "c.secret is left as it was"

	# To start over: remove the list, and run install.sh from a checkout
	# you trust.
	git rm -q --cached c.secret
	git commit -q -m "remove it"
	rm c.secret
	set_list
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status after the list was removed"
	assert_eq "$(the_list)" "kms ${KMS_ARN}"$'\n'"kms ${KMS_ARN} ${KMS_ROLE}" "the list, written again"
}

# A list that git reads from anywhere is a list: with one in the user's
# own config, or given for the run, install.sh writes none into the
# clone, and what the clone tracks is held to that list at once.
test_allow_install_keeps_a_list_set_outside_the_clone() {
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	foreign_doc hc_vault | commit_blob v.secret "a file that names a Vault"
	cd ..

	fresh_clone origin clone
	watching_sops
	git config --global "${ALLOW_KEY}" none
	watched "${TOOL}/install.sh"
	git config --global --unset-all "${ALLOW_KEY}"
	assert_eq "${RC}" "3" "install.sh exit status with a list in the user's config"
	assert_not_contains "${OUT}" "Key services:" "install.sh writes no list"
	assert_eq "$(the_list)" "" "the list in .git/config"
	assert_contains "${OUT}" " KEY SERVICES THIS CLONE DOES NOT ALLOW" "install.sh lists the file"
	assert_contains "${OUT}" "   - v.secret"$'\n' "the file"
	assert_not_contains "$(cat ../sops-started)" "v.secret" "sops was started for v.secret"
	assert_eq "$(cat .env)" "A=1" ".env was decrypted"
	cd ..

	# Given for this run only, as `git -c` gives a setting.
	fresh_clone origin clone2
	: >../sops-started
	run env_with_config "${ALLOW_KEY}" none env SGF_SOPS_STARTED="${PWD}/../sops-started" PATH="${PWD}/../watching-sops:${PATH}" "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status with a list given for the run"
	assert_not_contains "${OUT}" "Key services:" "install.sh writes no list"
	assert_eq "$(the_list)" "" "the list in .git/config"
	assert_not_contains "$(cat ../sops-started)" "v.secret" "sops was started for v.secret"
}

# The first list comes from the default branch: the commit that
# refs/remotes/origin/HEAD points to. Not from the branch that is checked
# out: its files are what the list is there to judge. And the secrets of
# the default branch are the files its own .gitattributes marks.
test_allow_install_reads_the_first_list_from_the_default_branch() {
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	# main: .env names an age key and a KMS key, old.secret a GCP key, and
	# an example in the docs, which is no secret there, names a Vault.
	set_list none "kms ${KMS_ARN}" "$(service_line gcp_kms)"
	stored .env | with_kms_key "${KMS_ARN}" | commit_blob .env "re-keyed for a KMS key"
	foreign_doc gcp_kms | commit_blob old.secret "a secret for a GCP key"
	foreign_doc hc_vault | commit_blob example.json "an example for the docs"
	cd ..
	# A branch someone pushed, from a clone without the filters: a new
	# secret that names a Vault, old.secret is gone, and its .gitattributes
	# makes the example a secret.
	git clone -q origin theirs
	(
		cd theirs || exit 1
		git checkout -q -b review-me
		foreign_doc hc_vault | swap "${VAULT}" "${VAULT}/theirs" | commit_blob ci.secret "ci settings"
		git update-index --force-remove old.secret
		printf 'example.json filter=sops diff=sops\n' >>.gitattributes
		git add .gitattributes
		git commit -q -m "remove old.secret, and the example is a secret"
		git push -q origin review-me
	)

	# A clone that checks the branch out before install.sh runs.
	fresh_clone origin clone
	git checkout -q review-me
	watching_sops
	watched "${TOOL}/install.sh"
	assert_contains "${OUT}" "Key services: this clone allows these from now on (${ALLOW_KEY} in .git/config)." "install.sh says what it allowed"
	assert_contains "${OUT}" "  Read from the default branch (origin/main, commit $(git rev-parse origin/main | cut -c1-12))."$'\n' "install.sh says which commit it read"
	assert_eq "$(the_list)" "kms ${KMS_ARN}"$'\n'"$(service_line gcp_kms)" "the list: the secrets of main, and nothing of the branch"
	# What the branch brings is held to that list at once.
	assert_eq "${RC}" "3" "install.sh exit status"
	assert_contains "${OUT}" " KEY SERVICES THIS CLONE DOES NOT ALLOW" "install.sh lists the files of the branch"
	assert_contains "${OUT}" "   - ci.secret"$'\n' "the new secret of the branch"
	assert_contains "${OUT}" "   - example.json"$'\n' "the file the branch made a secret"
	assert_contains "${OUT}" "   git config --local --add ${ALLOW_KEY} 'hc_vault ${VAULT}/theirs'"$'\n' "the line that would allow it"
	assert_not_contains "$(cat ../sops-started)" "ci.secret" "sops was started for ci.secret"
	assert_not_contains "$(cat ../sops-started)" "example.json" "sops was started for example.json"
	assert_eq "$(cat ci.secret)" "$(foreign_doc hc_vault | swap "${VAULT}" "${VAULT}/theirs")" "ci.secret is left as ciphertext"
	assert_eq "$(cat .env)" "A=1" ".env, which names what main names, was decrypted"
	assert_eq "$(ls -d "${TMPDIR}"/tmp.* 2>/dev/null || true)" "" "the temporary index is gone"
	cd ..

	# A clone at an older commit, from before the KMS key: the list holds
	# the key all the same, and the .env of main checks out.
	fresh_clone origin clone2
	git checkout -q --detach origin/main~3
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status at an older commit"
	assert_eq "$(the_list)" "kms ${KMS_ARN}"$'\n'"$(service_line gcp_kms)" "the list at an older commit"
	rm .env
	run git checkout -q origin/main -- .env
	assert_eq "${RC}" "0" "checkout of the .env of main"
	assert_eq "$(cat .env)" "A=1" ".env of main"
	assert_contains "$(git cat-file blob :.env)" "${KMS_ARN}" "the .env of main names the KMS key"
}

# A line such as ".env -filter" in .git/info/attributes takes a secret of
# the default branch off the files git marks, also in the index of that
# commit. A first list made then would leave its key services out for
# good, so none is written and nothing is installed. Without the line,
# the next run writes the whole list.
test_allow_install_writes_no_list_while_local_attributes_hide_a_secret() {
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	set_list none "kms ${KMS_ARN}"
	stored .env | with_kms_key "${KMS_ARN}" | commit_blob .env "re-keyed for a KMS key"
	cd ..
	fresh_clone origin clone
	printf '.env -filter\n' >>.git/info/attributes
	watching_sops
	watched "${TOOL}/install.sh"
	assert_eq "${RC}" "1" "install.sh exit status with the line"
	assert_contains "${OUT}" "info/attributes:1: .env -filter"$'\n' "install.sh names the line"
	assert_contains "${OUT}" "No list of key services was written, and nothing was installed." "install.sh says what it did not do"
	assert_eq "$(the_list)" "" "the list with the line"
	assert_eq "$(git config --local --get filter.sops.clean || true)" "" "the clean filter with the line"

	: >.git/info/attributes
	watched "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status without the line"
	assert_eq "$(the_list)" "kms ${KMS_ARN}" "the list without the line"
	assert_eq "$(cat .env)" "A=1" ".env without the line"
}

# A macro that only the .gitattributes of the default branch defines.
# On another branch, a line of .git/info/attributes that sets it does
# nothing to the files there, but in the index of the default branch it
# takes .env off the files git marks: install.sh checks such lines
# against that commit, and writes no list while one is there.
test_allow_install_checks_local_attributes_against_the_default_branch() {
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	set_list none "kms ${KMS_ARN}"
	stored .env | with_kms_key "${KMS_ARN}" | commit_blob .env "re-keyed for a KMS key"
	git branch old
	printf '[attr]plain -filter\n' >>.gitattributes
	git add .gitattributes
	git commit -q -m "a macro"
	cd ..
	fresh_clone origin clone
	git checkout -q old
	printf '.env plain\n' >>.git/info/attributes
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "1" "install.sh exit status with the line"
	assert_contains "${OUT}" "info/attributes:1: .env plain"$'\n' "install.sh names the line"
	assert_contains "${OUT}" "No list of key services was written, and nothing was installed." "install.sh says what it did not do"
	assert_eq "$(the_list)" "" "the list with the line"
	[[ ! -e "$(installed_dir)" ]] || fail "install.sh installed the copy with the line"

	: >.git/info/attributes
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status without the line"
	assert_eq "$(the_list)" "kms ${KMS_ARN}" "the list without the line"
}

# left_values : the values that runs of install.sh left in sections of
# their own, one per line
left_values() {
	git config --local --get-regexp '^sops-git-filters-first-list\.' | sed 's/^.*\.allow //' || true
}

# Each run writes into a section of its own. The section of a run that
# is going on (its process is alive) is left alone, and so is the
# section of a run on another host, which cannot be asked. The section
# of a run that is over is removed.
test_allow_install_leaves_the_section_of_another_run_alone() {
	local pid live gone away
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	set_list none "kms ${KMS_ARN}"
	stored .env | with_kms_key "${KMS_ARN}" | commit_blob .env "re-keyed for a KMS key"
	cd ..
	fresh_clone origin clone
	sh -c 'exit 0' &
	pid=$!
	wait "${pid}" || true
	live="sops-git-filters-first-list.$$ ${HOSTNAME:-} ${OSTYPE:-} 1"
	gone="sops-git-filters-first-list.${pid} ${HOSTNAME:-} ${OSTYPE:-} 2"
	away="sops-git-filters-first-list.${pid} elsewhere.invalid ${OSTYPE:-} 3"
	git config --local --add "${live}.allow" "$(service_line gcp_kms)"
	git config --local --add "${gone}.allow" "$(service_line hckms)"
	git config --local --add "${away}.allow" "$(service_line azure_kv)"
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status"
	assert_eq "$(the_list)" "kms ${KMS_ARN}" "the list"
	assert_eq "$(git config --local --get-all "${live}.allow" || true)" "$(service_line gcp_kms)" "the section of the run that is going on"
	assert_eq "$(git config --local --get-all "${gone}.allow" || true)" "" "the section of the run that is over"
	assert_eq "$(git config --local --get-all "${away}.allow" || true)" "$(service_line azure_kv)" "the section of the run on another host"
	assert_eq "$(cat .env)" "A=1" ".env was decrypted"
}

# A first list that cannot be made whole is not written: no later run
# adds to a list, so a key service left out would stay left out. A
# secret of the default branch that git cannot read (a partial clone
# without a connection, when the branch that is checked out has no such
# file), a list that git config could write only half of, values that
# another run took away while this one wrote, and a run killed between
# two values. A run that finds the list of another one when its own
# values are written keeps that list.
test_allow_install_writes_no_list_it_could_not_finish() {
	local missing
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	set_list none "kms ${KMS_ARN}" "$(service_line gcp_kms)"
	stored .env | with_kms_key "${KMS_ARN}" | commit_blob .env "re-keyed for a KMS key"
	foreign_doc gcp_kms | commit_blob old.secret "a secret for a GCP key"
	cd ..
	git clone -q origin theirs
	(
		cd theirs || exit 1
		git checkout -q -b cleanup
		git update-index --force-remove old.secret
		git commit -q -m "remove old.secret"
		git push -q origin cleanup
	)

	fresh_clone origin clone
	git checkout -q cleanup
	missing="$(git rev-parse origin/main:old.secret)"
	stub ../fakebin git <<'STUB'
case "${SGF_STUB_MODE}: $* " in
missing:*" cat-file "*" ${SGF_MISSING} "*)
	echo "fatal: unable to read ${SGF_MISSING} (a stand-in: the object is not here)" >&2
	exit 128
	;;
half:*" config --local --add sops-git-filters-first-list."*".allow gcp_kms "*)
	echo "error: could not lock config file .git/config (a stand-in)" >&2
	exit 255
	;;
changed:*" config --local --add sops-git-filters-first-list."*".allow gcp_kms "*)
	# A run that took this one for a run that is over.
	"${REAL}" "$1" "$2" config --local --remove-section "${6%.allow}"
	;;
other:*" config --local --add sops-git-filters-first-list."*".allow gcp_kms "*)
	# A run that wrote its list in the meantime.
	"${REAL}" "$1" "$2" config --local --add sops-git-filters.allow "${SGF_OTHER_LIST}"
	;;
kill:*" config --local --add sops-git-filters-first-list."*".allow gcp_kms "*)
	kill -9 "${PPID}"
	exit 137
	;;
esac
exec "${REAL}" "$@"
STUB

	# The blob of old.secret cannot be read.
	run env SGF_STUB_MODE=missing SGF_MISSING="${missing}" PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/install.sh"
	assert_eq "${RC}" "1" "install.sh exit status when a secret of the default branch cannot be read"
	assert_contains "${OUT}" "Error: cannot read old.secret of the default branch (origin/main, commit $(git rev-parse origin/main | cut -c1-12)) from git (object ${missing})." "install.sh names the file"
	assert_contains "${OUT}" "No list of key services was written, and nothing was installed." "install.sh says what it did not do"
	assert_not_contains "${OUT}" "Key services:" "install.sh wrote no list"
	assert_eq "$(the_list)" "" "the list"
	[[ ! -e "$(installed_dir)" ]] || fail "install.sh installed the copy without a list"
	assert_contains "$(cat .env)" "ENC[AES256_GCM,data:" "the working copy of .env"

	# git config takes the first value and fails at the second.
	run env SGF_STUB_MODE=half PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/install.sh"
	assert_eq "${RC}" "1" "install.sh exit status when the list cannot be written whole"
	assert_contains "${OUT}" "Error: cannot write ${ALLOW_KEY} into .git/config" "install.sh message"
	assert_contains "${OUT}" "No list of key services was written."$'\n'"Nothing was installed." "install.sh says what it did not do"
	assert_eq "$(the_list)" "" "the list: the first value was taken back"
	assert_eq "$(left_values)" "" "the values written so far"
	[[ ! -e "$(installed_dir)" ]] || fail "install.sh installed the copy with half a list"

	# Another run removes the values written so far.
	run env SGF_STUB_MODE=changed PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/install.sh"
	assert_eq "${RC}" "1" "install.sh exit status when another run changed its values"
	assert_contains "${OUT}" "Error: another run of install.sh changed the values this one wrote for the first list of key services." "install.sh message"
	assert_contains "${OUT}" "No list of key services was written."$'\n'"Nothing was installed." "install.sh says what it did not do"
	assert_eq "$(the_list)" "" "the list: what was left of the values is not the list"
	assert_eq "$(left_values)" "" "the values written"
	[[ ! -e "$(installed_dir)" ]] || fail "install.sh installed the copy with values another run changed"

	# Killed between two values: the list is still not there, and the
	# values written so far are not the list. The next run starts over.
	run env SGF_STUB_MODE=kill PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/install.sh"
	assert_ne "${RC}" "0" "install.sh exit status when it is killed"
	assert_eq "$(the_list)" "" "the list after a kill"
	assert_eq "$(left_values)" "kms ${KMS_ARN}" "the values written before the kill"
	[[ ! -e "$(installed_dir)" ]] || fail "install.sh installed the copy before the kill"

	# With a git that works: the whole list.
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status with a git that works"
	assert_eq "$(the_list)" "kms ${KMS_ARN}"$'\n'"$(service_line gcp_kms)" "the list"
	assert_eq "$(left_values)" "" "what the killed run left"
	assert_eq "$(cat .env)" "A=1" ".env was decrypted"

	# Another run wrote its list while this one wrote its values: that
	# list is kept, and these values are taken back.
	git config --local --unset-all "${ALLOW_KEY}"
	run env SGF_STUB_MODE=other SGF_OTHER_LIST="kms ${KMS_ARN}" PATH="${PWD}/../fakebin:${PATH}" "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status when another run wrote the list"
	assert_contains "${OUT}" "Key services: another run of install.sh wrote the list of this clone in the meantime; it is kept." "install.sh message"
	assert_contains "${OUT}" "    kms ${KMS_ARN}"$'\n' "install.sh shows that list"
	assert_eq "$(the_list)" "kms ${KMS_ARN}" "the list of the other run"
	assert_eq "$(left_values)" "" "the values of this run"
}

# A clone without refs/remotes/origin/HEAD has no default branch to
# read: the first list comes from the commit that is checked out, and
# install.sh says so.
test_allow_install_reads_the_checked_out_commit_without_a_default_branch() {
	new_repo origin
	foreign_doc kms | commit_blob a.secret "a secret for a KMS key"

	# No remote at all.
	set_list
	run "${TOOL}/install.sh"
	assert_contains "${OUT}" "  Read from the checked-out commit ($(git rev-parse HEAD | cut -c1-12)): this clone has no refs/remotes/origin/HEAD, which names the default branch."$'\n' "install.sh says which commit it read"
	assert_eq "$(the_list)" "kms ${KMS_ARN}" "the list of a repository without a remote"
	cd ..

	# The ref is gone (git remote set-head origin -d), or was never set (a
	# repository made with git init and git fetch, the checkout of a CI job).
	fresh_clone origin clone
	git remote set-head origin -d
	run "${TOOL}/install.sh"
	assert_contains "${OUT}" "  Read from the checked-out commit ($(git rev-parse HEAD | cut -c1-12)): this clone has no refs/remotes/origin/HEAD" "install.sh says which commit it read"
	assert_eq "$(the_list)" "kms ${KMS_ARN}" "the list"
	cd ..

	# No commit yet: nothing names a key service.
	git_init unborn
	cd unborn || exit 1
	vendor_tool
	# shellcheck disable=SC2119  # no extra recipients here
	write_sops_yaml
	printf '.env filter=sops diff=sops\n' >.gitattributes
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status in a repository without a commit"
	assert_contains "${OUT}" "Key services: this clone allows none from now on (${ALLOW_KEY} = none in .git/config)."$'\n'"  This repository has no commit yet, so no secret names one." "install.sh says what it allowed"
	assert_eq "$(the_list)" "none" "the list of a repository without a commit"
}

# The first list comes from a commit, not from the index: what is
# staged, or the other side of a merge that is still in progress, is
# nothing anyone has accepted yet.
test_allow_install_takes_the_first_list_from_the_commit() {
	local ours theirs staged
	new_repo origin
	printf 'A=1\n' >.env
	printf 'B=1\n' >b.secret
	git add .env b.secret
	git commit -q -m "two secrets"
	cd ..

	fresh_clone origin clone
	# Staged: a version of .env that names a Vault.
	staged="$(foreign_doc hc_vault | git hash-object -w --stdin)"
	git update-index --cacheinfo "100644,${staged},.env"
	# Half merged: their version of b.secret (stage 3) names a KMS key.
	ours="$(blob_id b.secret)"
	theirs="$(foreign_doc kms | git hash-object -w --stdin)"
	printf '0 0000000000000000000000000000000000000000\tb.secret\n100644 %s 1\tb.secret\n100644 %s 2\tb.secret\n100644 %s 3\tb.secret\n' \
		"${ours}" "${ours}" "${theirs}" | git update-index --index-info
	assert_eq "$(git ls-files -u -- b.secret | wc -l | tr -d ' ')" "3" "stages of b.secret"

	watching_sops
	watched "${TOOL}/install.sh"
	assert_contains "${OUT}" "Key services: this clone allows none from now on (${ALLOW_KEY} = none in .git/config)." "install.sh says what it allowed"
	assert_eq "$(the_list)" "none" "the list"
	# The staged version is held to it at once.
	assert_eq "${RC}" "3" "install.sh exit status"
	assert_contains "${OUT}" "   - .env"$'\n' "the staged file is listed"
	assert_contains "${OUT}" "   hc_vault ${VAULT}"$'\n' "its key service"
	assert_not_contains "$(cat ../sops-started)" "--filename-override .env" "sops was started for the staged .env"
}

# A clone that an install.sh before v5.0.0 set up has the filters and no
# list. The first run of this install.sh gives it one, and what worked
# goes on working.
test_allow_install_upgrades_a_clone_without_a_list() {
	local format
	for format in json dotenv; do
		new_repo "repo-${format}" "${format}"
		printf 'A=1\n' >.env
		git add .env
		git commit -q -m "add .env"
		set_list none "kms ${KMS_ARN}"
		if [[ "${format}" == "json" ]]; then
			stored .env | with_kms_key "${KMS_ARN}" | commit_blob .env "re-keyed for a KMS key"
		else
			{
				stored .env
				key_lines kms
			} | commit_blob .env "re-keyed for a KMS key"
		fi
		# As v4.0.1 left it: no list, and its version next to the copy.
		set_list
		printf 'version=4.0.1\nsource=%s\n' "$(installed_source)" >"$(installed_dir)/INSTALLED"

		run "${TOOL}/install.sh"
		assert_eq "${RC}" "0" "install.sh exit status (${format})"
		assert_contains "${OUT}" "Key services: this clone allows these from now on" "install.sh says what it allowed (${format})"
		assert_contains "${OUT}" "    kms ${KMS_ARN}"$'\n' "install.sh names the key service (${format})"
		assert_eq "$(the_list)" "kms ${KMS_ARN}" "the list (${format})"
		# The everyday commands, with the real filters: the secret names an
		# age key and the KMS key.
		assert_eq "$(git status --porcelain)" "" "git status (${format})"
		rm .env
		git checkout -q -- .env
		assert_eq "$(cat .env)" "A=1" "a checkout of the secret (${format})"
		run git log -p -1 -- .env
		assert_eq "${RC}" "0" "git log -p (${format})"
		printf 'A=2\n' >.env
		git add .env
		git commit -q -m "edit .env"
		run git diff HEAD~1 HEAD -- .env
		assert_contains "${OUT}" "-A=1"$'\n'"+A=2" "git diff shows plaintext (${format})"
		run "${TOOL}/preflight.sh"
		assert_eq "${RC}" "0" "preflight.sh exit status (${format})"

		# A repository with age keys only: "none".
		git rm -q .env
		git commit -q -m "remove .env"
		set_list
		run "${TOOL}/install.sh"
		assert_contains "${OUT}" "Key services: this clone allows none from now on (${ALLOW_KEY} = none in .git/config)." "install.sh says that it allows none (${format})"
		assert_eq "$(the_list)" "none" "the list of a repository with age keys only (${format})"
		cd ..
	done
}

# A clone made before install.sh ran holds ciphertext. install.sh decrypts
# it, but starts sops for no file that names a key service off the list.
test_allow_install_does_not_decrypt_what_the_list_does_not_allow() {
	local type
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	printf '*.foreign filter=sops diff=sops\n' >>.gitattributes
	git add .gitattributes
	for type in ${KEY_TYPES}; do
		foreign_doc "${type}" | commit_blob "${type}.foreign" "a file with a ${type} entry"
	done
	cd ..

	fresh_clone origin clone
	# The list of this clone, set by hand before the first run.
	set_list none
	watching_sops
	watched "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status"
	assert_not_contains "${OUT}" "Key services:" "a list that is there is kept"
	assert_eq "$(the_list)" "none" "the list"
	assert_eq "$(cat .env)" "A=1" ".env was decrypted"
	assert_contains "${OUT}" " KEY SERVICES THIS CLONE DOES NOT ALLOW" "install.sh lists the files"
	for type in ${KEY_TYPES}; do
		assert_contains "${OUT}" "   - ${type}.foreign"$'\n' "the file with a ${type} entry"
		assert_contains "${OUT}" "   $(service_line "${type}")"$'\n' "the ${type} key service"
		assert_contains "${OUT}" "   git config --local --add ${ALLOW_KEY} '$(service_line "${type}")'"$'\n' "the line that allows ${type}"
		assert_eq "$(cat "${type}.foreign")" "$(foreign_doc "${type}")" "${type}.foreign is left as ciphertext"
	done
	assert_not_contains "$(cat ../sops-started)" ".foreign" "sops was started for a file off the list"
	assert_not_contains "${OUT}" "STILL ENCRYPTED IN THE WORKING TREE" "they are not listed as a missing key"

	# Without a list, the first run takes what the clone tracks: say so.
	set_list
	git checkout -q -- .env
	never_sops
	without_sops "${TOOL}/install.sh"
	for type in ${KEY_TYPES}; do
		assert_contains "${OUT}" "    $(service_line "${type}")"$'\n' "install.sh names the ${type} key service it allowed"
	done
	assert_contains "${OUT}" "Check that each of them is yours" "install.sh asks to check them"
}

# ── preflight.sh ────
test_allow_preflight_fails_without_starting_sops() {
	local type
	new_repo repo
	for type in ${KEY_TYPES}; do
		foreign_doc "${type}" | commit_blob "${type}.secret" "a file with a ${type} entry"
	done
	never_sops
	without_sops "${TOOL}/preflight.sh"
	assert_eq "${RC}" "1" "preflight.sh exit status"
	for type in ${KEY_TYPES}; do
		assert_contains "${OUT}" "preflight: ${type}.secret names a key service that this clone does not allow:" "preflight.sh on the ${type} file"
		refusal_names "$(service_line "${type}")" "preflight.sh (${type})"
	done
	assert_contains "${OUT}" "preflight: do NOT pull, check out, merge or rebase now." "preflight.sh"
	sops_was_not_started

	# No list at all (preflight.sh of v5 in a clone that install.sh of v5
	# has not seen): the same, and the message says where a list comes from.
	set_list
	without_sops "${TOOL}/preflight.sh"
	assert_eq "${RC}" "1" "preflight.sh exit status without a list"
	assert_contains "${OUT}" "This clone has no list yet (${ALLOW_KEY} is not set). install.sh writes one" "preflight.sh without a list"
	assert_contains "${OUT}" "from the secrets of the default branch (origin/HEAD;" "preflight.sh says where the list comes from"
	# Not the line for one key service: a list of one value would keep
	# install.sh from writing the whole one.
	assert_not_contains "${OUT}" "git config --local --add" "preflight.sh without a list"
	sops_was_not_started "no list"

	# Allowed: sops is started (and the stand-in fails).
	for type in ${KEY_TYPES}; do
		git config --local --add "${ALLOW_KEY}" "$(service_line "${type}")"
	done
	without_sops "${TOOL}/preflight.sh"
	assert_not_contains "${OUT}" "does not allow" "preflight.sh with every key service allowed"
	assert_eq "$(grep -c 'started: decrypt' ../sops-started)" "6" "decryptions sops was started for"
}

# ── rekey.sh ────
# sops updatekeys asks the key service a stored version names for the
# data key: not one off the list.
test_allow_rekey_does_not_ask_a_key_service_off_the_list() {
	local type index_before
	new_repo repo
	for type in ${KEY_TYPES}; do
		foreign_doc "${type}" | commit_blob "${type}.secret" "a file with a ${type} entry"
	done
	index_before="$(git ls-files -s)"
	never_sops
	without_sops "${TOOL}/rekey.sh"
	assert_eq "${RC}" "1" "rekey.sh exit status"
	for type in ${KEY_TYPES}; do
		assert_contains "${OUT}" "FAILED  ${type}.secret: the stored version names a key service that this clone does not allow:" "rekey.sh on the ${type} file"
		refusal_names "$(service_line "${type}")" "rekey.sh (${type})"
	done
	assert_contains "${OUT}" "0 file(s) re-keyed and staged, 0 already match .sops.yaml, 6 failed." "rekey.sh summary"
	sops_was_not_started
	assert_eq "$(git ls-files -s)" "${index_before}" "the index"

	# --dry-run asks the key service for the data key too: the same refusal.
	without_sops "${TOOL}/rekey.sh" --dry-run
	assert_eq "${RC}" "1" "rekey.sh --dry-run exit status"
	assert_contains "${OUT}" "FAILED  kms.secret: the stored version names a key service that this clone does not allow:" "rekey.sh --dry-run"
	assert_contains "${OUT}" "Dry run: 0 file(s) would be re-keyed, 0 already match .sops.yaml, 6 failed." "rekey.sh --dry-run summary"
	sops_was_not_started "--dry-run"

	# --check asks no key service: sops compares the names of the keys and
	# stops at its question, before it wants the data key. So it does not
	# ask the list either: it names the keys of every file, also in a
	# clone without a list (a CI job, which runs no install.sh).
	set_list
	watching_sops
	watched "${TOOL}/rekey.sh" --check
	assert_eq "${RC}" "1" "rekey.sh --check exit status"
	assert_not_contains "${OUT}" "does not allow" "rekey.sh --check"
	for type in ${KEY_TYPES}; do
		assert_contains "${OUT}" "differs  ${type}.secret"$'\n' "rekey.sh --check on the ${type} file"
	done
	assert_contains "${OUT}" "          removed: ${KMS_ARN}"$'\n' "rekey.sh --check names the KMS key"
	assert_contains "${OUT}" "Check: 0 file(s) match .sops.yaml, 6 name other keys, 0 could not be checked." "rekey.sh --check summary"
	assert_contains "$(cat ../sops-started)" " updatekeys " "sops was started for the check"
	assert_not_contains "$(cat ../sops-started)" "--yes" "sops updatekeys got --yes from rekey.sh --check"
	assert_eq "$(git ls-files -s)" "${index_before}" "the index"
}

# The new keys come from .sops.yaml and are known only from the result: a
# result that names a key service off the list is not staged.
test_allow_rekey_does_not_stage_a_result_off_the_list() {
	local index_before
	new_repo repo
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	index_before="$(git ls-files -s)"
	foreign_doc gcp_kms >../result.json
	stub "${PWD}/../fake-updatekeys" sops <<'STUB'
case " $* " in
*" updatekeys "*)
	for last in "$@"; do :; done
	cat "${SGF_FAKE_RESULT}" >"${last}"
	exit 0
	;;
esac
exec "${REAL}" "$@"
STUB
	run env SGF_FAKE_RESULT="${PWD}/../result.json" PATH="${PWD}/../fake-updatekeys:${PATH}" "${TOOL}/rekey.sh"
	assert_eq "${RC}" "1" "rekey.sh exit status"
	assert_contains "${OUT}" "FAILED  .env: .sops.yaml gives it a key service that this clone does not allow:" "rekey.sh"
	assert_contains "${OUT}" "              gcp_kms ${GCP_KEY}"$'\n' "the key service"
	assert_contains "${OUT}" "git config --local --add ${ALLOW_KEY} 'gcp_kms ${GCP_KEY}'" "the line that allows it"
	assert_eq "$(git ls-files -s)" "${index_before}" "the index"

	run env SGF_FAKE_RESULT="${PWD}/../result.json" PATH="${PWD}/../fake-updatekeys:${PATH}" "${TOOL}/rekey.sh" --dry-run
	assert_eq "${RC}" "1" "rekey.sh --dry-run exit status"
	assert_not_contains "${OUT}" "would re-key" "rekey.sh --dry-run"

	set_list none "gcp_kms projects/p/*"
	run env SGF_FAKE_RESULT="${PWD}/../result.json" PATH="${PWD}/../fake-updatekeys:${PATH}" "${TOOL}/rekey.sh"
	assert_eq "${RC}" "0" "rekey.sh exit status with the key service on the list"
	assert_eq "$(stored .env)" "$(cat ../result.json)" "the staged blob"
}

# ── File names in the refusals ────
# A refusal names the file as git prints it: a name with a control
# character in double quotes, with C-style escapes, so that it cannot
# start a line of its own in the message or a terminal escape
# (tests/test_names_and_content.sh). Every message of this file's
# checks that names a file, with such a name. No file of that name is
# made: the filters and the merge driver get it as an argument, the
# others find it in the index.
test_allow_refusals_name_a_file_as_git_prints_it() {
	local name=$'red\033[31m\nline.secret' shown='"red\033[31m\nline.secret"' oid
	index_takes "${name}"
	[[ ${#REFUSED[@]} -eq 0 ]] || skip "git takes no index entry named $(printf '%q' "${name}")"
	new_repo repo
	never_sops

	without_sops "${TOOL}/smudge-filter.sh" json "${name}" <<<"$(foreign_doc hc_vault)"
	assert_eq "${RC}" "1" "smudge filter exit status"
	assert_contains "${OUT}" "sops smudge filter: ${shown} names a key service that this clone does not allow:"$'\n' "smudge filter"
	assert_not_contains "${OUT}" $'\033' "smudge filter"

	# The clean filter: a foreign document in the working tree, ...
	without_sops "${TOOL}/clean-filter.sh" "${name}" <<<"$(foreign_doc kms)"
	assert_ne "${RC}" "0" "clean filter exit status, a foreign document"
	assert_contains "${OUT}" "ERROR: ${shown} is a SOPS document, but not the version git holds, and it names a key"$'\n' "clean filter, a foreign document"
	assert_not_contains "${OUT}" $'\033' "clean filter, a foreign document"
	# ... what sops returned, ...
	foreign_doc kms >../result.json
	stub "${PWD}/../fake-encrypt" sops <<'STUB'
case " $* " in
*" encrypt "*)
	cat >/dev/null
	cat "${SGF_FAKE_RESULT}"
	exit 0
	;;
esac
exec "${REAL}" "$@"
STUB
	run env SGF_FAKE_RESULT="${PWD}/../result.json" PATH="${PWD}/../fake-encrypt:${PATH}" "${TOOL}/clean-filter.sh" "${name}" <<<'A=1'
	assert_ne "${RC}" "0" "clean filter exit status, a result off the list"
	assert_contains "${OUT}" "ERROR: .sops.yaml gives ${shown} a key service that this clone does not allow. Refusing to stage it:"$'\n' "clean filter, a result off the list"
	assert_not_contains "${OUT}" $'\033' "clean filter, a result off the list"
	# ... and the version git holds.
	oid="$(foreign_doc gcp_kms | git hash-object -w --stdin)"
	git update-index --add --cacheinfo "100644,${oid},${name}"
	without_sops "${TOOL}/clean-filter.sh" "${name}" <<<'A=2'
	assert_ne "${RC}" "0" "clean filter exit status, the version git holds"
	assert_contains "${OUT}" "ERROR: the version of ${shown} that git holds names a key service that this clone does not allow:"$'\n' "clean filter, the version git holds"
	assert_not_contains "${OUT}" $'\033' "clean filter, the version git holds"

	# The merge driver: a version off the list, and one with a NUL byte.
	: >../empty
	: >../ours
	foreign_doc azure_kv >../theirs
	without_sops "${TOOL}/merge-driver.sh" ../empty ../ours ../theirs 7 "${name}"
	assert_eq "${RC}" "129" "merge driver exit status"
	assert_contains "${OUT}" "sops merge driver: their version of ${shown} names a key service that this clone does not allow:"$'\n' "merge driver"
	assert_not_contains "${OUT}" $'\033' "merge driver"
	printf '\000' >>../theirs
	without_sops "${TOOL}/merge-driver.sh" ../empty ../ours ../theirs 7 "${name}"
	assert_eq "${RC}" "129" "merge driver exit status, a NUL byte"
	assert_contains "${OUT}" "sops merge driver: their version of ${shown} holds NUL bytes: it is not a SOPS document." "merge driver, a NUL byte"
	assert_not_contains "${OUT}" $'\033' "merge driver, a NUL byte"

	# The scripts that read the index.
	without_sops "${TOOL}/preflight.sh"
	assert_eq "${RC}" "1" "preflight.sh exit status"
	assert_contains "${OUT}" "preflight: ${shown} names a key service that this clone does not allow:"$'\n' "preflight.sh"
	assert_not_contains "${OUT}" $'\033' "preflight.sh"

	without_sops "${TOOL}/rekey.sh"
	assert_eq "${RC}" "1" "rekey.sh exit status"
	assert_contains "${OUT}" "FAILED  ${shown}: the stored version names a key service that this clone does not allow:"$'\n' "rekey.sh"
	assert_not_contains "${OUT}" $'\033' "rekey.sh"
	# What sops updatekeys returned names one: the stored version is allowed.
	set_list none "$(service_line gcp_kms)"
	stub "${PWD}/../fake-updatekeys" sops <<'STUB'
case " $* " in
*" updatekeys "*)
	for last in "$@"; do :; done
	cat "${SGF_FAKE_RESULT}" >"${last}"
	exit 0
	;;
esac
exec "${REAL}" "$@"
STUB
	run env SGF_FAKE_RESULT="${PWD}/../result.json" PATH="${PWD}/../fake-updatekeys:${PATH}" "${TOOL}/rekey.sh"
	assert_eq "${RC}" "1" "rekey.sh exit status, a result off the list"
	assert_contains "${OUT}" "FAILED  ${shown}: .sops.yaml gives it a key service that this clone does not allow:"$'\n' "rekey.sh, a result off the list"
	assert_not_contains "${OUT}" $'\033' "rekey.sh, a result off the list"
	set_list none

	without_sops "${TOOL}/install.sh"
	assert_eq "${RC}" "3" "install.sh exit status"
	assert_contains "${OUT}" " KEY SERVICES THIS CLONE DOES NOT ALLOW" "install.sh"
	assert_contains "${OUT}" $'\n'"   - ${shown}"$'\n' "install.sh names the file"
	assert_not_contains "${OUT}" $'\033' "install.sh"
}

# ── The way out: "any" ────
# With "any" in the list sops is started on every blob, as before v5.0.0:
# for any key service, and for what is no SOPS document.
test_allow_any_starts_sops_on_everything() {
	local type smudge
	new_repo repo
	never_sops
	smudge="$(installed_dir)/smudge-filter.sh"
	set_list any
	for type in ${KEY_TYPES}; do
		: >../sops-started
		without_sops "${smudge}" json x.secret <<<"$(foreign_doc "${type}")"
		assert_not_contains "${OUT}" "does not allow" "the smudge filter with any (${type})"
		sops_was_started "any, ${type}"
		assert_contains "$(cat ../sops-started)" "[SOPS_HC_VAULT_ALLOWLIST=unset]" "sops is not held to any Vault address"
	done
	: >../sops-started
	without_sops "${smudge}" json x.secret <<<'A=1'
	assert_contains "${OUT}" "cannot decrypt x.secret (sops' message is above)." "the smudge filter on plaintext, with any"
	sops_was_started "any, plaintext"

	# install.sh keeps a list that says "any", and decrypts as before.
	foreign_doc hc_vault | commit_blob v.secret "a file that names a Vault"
	foreign_doc hc_vault >v.secret
	: >../sops-started
	without_sops "${TOOL}/install.sh"
	assert_eq "$(the_list)" "any" "the list after install.sh"
	assert_not_contains "${OUT}" "KEY SERVICES THIS CLONE DOES NOT ALLOW" "install.sh with any"
	assert_contains "$(cat ../sops-started)" "--filename-override v.secret" "install.sh started sops for the file"

	# For one command: git -c hands the setting to the filter.
	set_list none
	: >../sops-started
	without_sops git cat-file --filters HEAD:v.secret
	assert_contains "${OUT}" "names a key service that this clone does not allow" "git cat-file --filters"
	sops_was_not_started "one command, without any"
	without_sops git -c "${ALLOW_KEY}=any" cat-file --filters HEAD:v.secret
	assert_not_contains "${OUT}" "does not allow" "git -c ${ALLOW_KEY}=any cat-file --filters"
	sops_was_started "one command, with any"
}

# ── age and KMS, end to end ────
# A repository whose secrets name an age key and an AWS KMS key, with the
# real filters and the real sops (which decrypts with the age key and
# asks AWS nothing): install.sh allows that key, the everyday commands
# work, and a file that names a key of another account is refused until
# the list holds it.
test_allow_age_and_kms_end_to_end() {
	new_repo origin
	printf 'A=1\n' >.env
	git add .env
	git commit -q -m "add .env"
	# The clone of the teammate who added the KMS key: it allows it.
	set_list none "kms ${KMS_ARN}"
	stored .env | with_kms_key "${KMS_ARN}" | commit_blob .env "re-keyed for a KMS key"
	cd ..

	fresh_clone origin clone
	run "${TOOL}/install.sh"
	assert_eq "${RC}" "0" "install.sh exit status"
	assert_eq "$(the_list)" "kms ${KMS_ARN}" "the list"
	assert_eq "$(cat .env)" "A=1" ".env after install.sh"

	printf 'A=2\n' >.env
	run git add .env
	assert_eq "${RC}" "0" "git add"
	git commit -q -m "edit .env"
	run git diff HEAD~1 HEAD
	assert_contains "${OUT}" "-A=1"$'\n'"+A=2" "git diff shows plaintext"
	run git log -p -2 -- .env
	assert_eq "${RC}" "0" "git log -p"
	git checkout -q HEAD~1
	assert_eq "$(cat .env)" "A=1" ".env at the commit before"
	git checkout -q main
	assert_eq "$(cat .env)" "A=2" ".env on main"
	run "${TOOL}/preflight.sh"
	assert_eq "${RC}" "0" "preflight.sh exit status"

	# A file that names a key of another account.
	git cat-file blob HEAD~1:.env | swap "${KMS_ARN}" "${OTHER_KMS_ARN}" | commit_blob other.secret "a key of another account"
	run git checkout -q -- other.secret
	assert_ne "${RC}" "0" "checkout of a file that names a key of another account"
	refusal_names "kms ${OTHER_KMS_ARN}" "the smudge filter"
	[[ ! -e other.secret ]] || fail "other.secret was written"
	run "${TOOL}/preflight.sh"
	assert_eq "${RC}" "1" "preflight.sh exit status with that file tracked"
	# The whole account, by a value that ends in "*".
	git config --local --add "${ALLOW_KEY}" "kms arn:aws:kms:eu-central-1:999999999999:*"
	run git checkout -q -- other.secret
	assert_eq "${RC}" "0" "checkout with the account on the list"
	assert_eq "$(cat other.secret)" "A=1" "other.secret"
	run "${TOOL}/preflight.sh"
	assert_eq "${RC}" "0" "preflight.sh exit status with the account on the list"
}

# A repository with age keys only: the list says "none", and nothing of
# the everyday work needs more. (Every other test of this suite runs with
# that list too.)
test_allow_age_only_end_to_end() {
	local format
	for format in json dotenv; do
		new_repo "repo-${format}" "${format}"
		assert_eq "$(the_list)" "none" "the list (${format})"
		printf 'A=1\n' >.env
		git add .env
		git commit -q -m "add .env"
		printf 'A=2\n' >.env
		git commit -q -am "edit .env"
		run git diff HEAD~1 HEAD
		assert_contains "${OUT}" "-A=1"$'\n'"+A=2" "git diff shows plaintext (${format})"
		git checkout -q HEAD~1
		assert_eq "$(cat .env)" "A=1" ".env at the commit before (${format})"
		git checkout -q main
		write_sops_yaml "${AGE_PUB_B}"
		run "${TOOL}/rekey.sh"
		assert_eq "${RC}" "0" "rekey.sh exit status (${format})"
		run "${TOOL}/preflight.sh"
		assert_eq "${RC}" "0" "preflight.sh exit status (${format})"
		assert_eq "$(the_list)" "none" "the list afterwards (${format})"
		cd ..
	done
}
