#!/usr/bin/env bash
# merge-driver.sh (merge=sops)
# shellcheck disable=SC2154  # OUT/RC/TOOL/AGE_* come from tests/lib.sh

# merge_repo [json|dotenv] : a repository with merge=sops on .env, a base
# commit (A=1, B=2, C=3) and a branch "theirs". Leaves the caller on "theirs".
merge_repo() {
	new_repo repo "${1:-json}"
	printf '.env filter=sops diff=sops merge=sops\n' >.gitattributes
	git add .gitattributes
	git commit -q -m "merge=sops on .env"
	printf 'A=1\nB=2\nC=3\n' >.env
	git add .env
	git commit -q -m "base"
	git checkout -q -b theirs
}

# commit_env <message> <content> : replace .env and commit it
commit_env() {
	printf '%s' "$2" >.env
	git add .env
	git commit -q -m "$1"
}

# no_plaintext_in_objects <marker> : no blob in the object store holds <marker>
no_plaintext_in_objects() {
	local id
	for id in $(git cat-file --batch-all-objects --batch-check='%(objectname) %(objecttype)' | awk '$2 == "blob" {print $1}'); do
		if git cat-file blob "${id}" | grep -q -- "$1"; then
			fail "blob ${id} holds plaintext ($1)"
		fi
	done
}

test_merge_json_combines_changes_to_different_lines() {
	merge_repo json
	commit_env "theirs: C" $'A=1\nB=2\nC=theirs\n'
	git checkout -q main
	commit_env "ours: A" $'A=ours\nB=2\nC=3\n'

	merge_driver_needs_ort
	run git merge --no-edit theirs
	assert_eq "${RC}" "0" "git merge exit status"
	assert_eq "$(cat .env)" $'A=ours\nB=2\nC=theirs' "merged working copy"
	assert_eq "$(plain_of_stored .env)" $'A=ours\nB=2\nC=theirs' "merged blob"
	assert_eq "$(git status --porcelain)" "" "git status"
	run "${TOOL}/encryption-guard.sh"
	assert_eq "${RC}" "0" "guard after the merge"
	no_plaintext_in_objects 'C=theirs'
}

test_merge_dotenv_combines_changes_to_different_lines() {
	merge_repo dotenv
	commit_env "theirs: C" $'A=1\nB=2\nC=theirs\n'
	git checkout -q main
	commit_env "ours: A" $'A=ours\nB=2\nC=3\n'

	merge_driver_needs_ort
	run git merge --no-edit theirs
	assert_eq "${RC}" "0" "git merge exit status"
	assert_eq "$(cat .env)" $'A=ours\nB=2\nC=theirs' "merged working copy"
	assert_eq "$(plain_of_stored .env dotenv)" $'A=ours\nB=2\nC=theirs' "merged blob"
	assert_eq "$(git status --porcelain)" "" "git status"
}

# Both sides changed the same line: an ordinary conflict, markers in plaintext.
test_merge_json_conflict_can_be_resolved() {
	merge_repo json
	commit_env "theirs: C" $'A=1\nB=2\nC=theirs\n'
	git checkout -q main
	commit_env "ours: C" $'A=1\nB=2\nC=ours\n'

	run git merge --no-edit theirs
	assert_ne "${RC}" "0" "git merge exit status"
	git rev-parse -q --verify MERGE_HEAD >/dev/null || fail "no merge in progress (MERGE_HEAD missing)"
	assert_ne "$(git ls-files -u -- .env)" "" "conflict stages in the index"
	assert_contains "$(cat .env)" "<<<<<<< ours" "working copy"
	assert_contains "$(cat .env)" "C=ours" "working copy"
	assert_contains "$(cat .env)" "C=theirs" "working copy"

	printf 'A=1\nB=2\nC=resolved\n' >.env
	git add .env
	git commit -q --no-edit
	assert_eq "$(plain_of_stored .env)" $'A=1\nB=2\nC=resolved' "resolved blob"
	assert_eq "$(git status --porcelain)" "" "git status"
	no_plaintext_in_objects 'C=ours'
	no_plaintext_in_objects 'C=resolved'
}

# dotenv cannot hold marker lines: our version stays, the conflict is reported.
test_merge_dotenv_conflict_keeps_ours_and_can_take_theirs() {
	merge_repo dotenv
	commit_env "theirs: C" $'A=1\nB=2\nC=theirs\n'
	git checkout -q main
	commit_env "ours: C" $'A=1\nB=2\nC=ours\n'

	run git merge --no-edit theirs
	assert_ne "${RC}" "0" "git merge exit status"
	git rev-parse -q --verify MERGE_HEAD >/dev/null || fail "no merge in progress (MERGE_HEAD missing)"
	assert_eq "$(cat .env)" $'A=1\nB=2\nC=ours' "working copy keeps our version"
	assert_contains "${OUT}" "OUR version was kept" "driver message"

	# The command the message prints, pasted in a subdirectory.
	local line
	line="$(printf '%s\n' "${OUT}" | grep 'Take a side: ' | head -1)"
	line="${line#*Take a side: }"
	line="${line%(or --ours)*}"
	assert_contains "${line}" "git checkout --theirs -- " "test fixture: the printed line"
	mkdir -p sub
	(cd sub && eval "${line}")
	assert_eq "$(cat .env)" $'A=1\nB=2\nC=theirs' "working copy after checkout --theirs"
	git add .env
	git commit -q --no-edit
	assert_eq "$(plain_of_stored .env dotenv)" $'A=1\nB=2\nC=theirs' "resolved blob"
}

test_merge_abort_restores_our_version() {
	merge_repo json
	commit_env "theirs: C" $'A=1\nB=2\nC=theirs\n'
	git checkout -q main
	commit_env "ours: C" $'A=1\nB=2\nC=ours\n'

	run git merge --no-edit theirs
	assert_ne "${RC}" "0" "git merge exit status"
	git merge --abort
	assert_eq "$(cat .env)" $'A=1\nB=2\nC=ours' "working copy after merge --abort"
	assert_eq "$(git status --porcelain)" "" "git status"
}

# Without keys the driver cannot merge. The file must stay as it was.
test_merge_without_keys_leaves_the_file_alone() {
	merge_repo json
	commit_env "theirs: C" $'A=1\nB=2\nC=theirs\n'
	git checkout -q main
	commit_env "ours: A" $'A=ours\nB=2\nC=3\n'

	run env SOPS_AGE_KEY_FILE="${NO_KEY}" git merge --no-edit theirs
	assert_ne "${RC}" "0" "git merge exit status"
	assert_contains "${OUT}" "cannot decrypt" "driver message"
	assert_eq "$(cat .env)" $'A=ours\nB=2\nC=3' "working copy is untouched"
	assert_eq "$(ls -d .git/sops-merge.* 2>/dev/null || true)" "" "no plaintext left under .git"
	if git rev-parse -q --verify MERGE_HEAD >/dev/null; then
		git merge --abort
	fi
	assert_eq "$(git status --porcelain)" "" "git status"
}

test_merge_rebase_combines_changes() {
	merge_repo json
	commit_env "theirs: C" $'A=1\nB=2\nC=theirs\n'
	git checkout -q main
	commit_env "ours: A" $'A=ours\nB=2\nC=3\n'

	merge_driver_needs_ort
	run git rebase theirs
	assert_eq "${RC}" "0" "git rebase exit status"
	assert_eq "$(cat .env)" $'A=ours\nB=2\nC=theirs' "working copy after rebase"
	assert_eq "$(git status --porcelain)" "" "git status"
}

test_merge_cherry_pick_combines_changes() {
	merge_repo json
	commit_env "theirs: C" $'A=1\nB=2\nC=theirs\n'
	git checkout -q main
	commit_env "ours: A" $'A=ours\nB=2\nC=3\n'

	merge_driver_needs_ort
	run git cherry-pick theirs
	assert_eq "${RC}" "0" "git cherry-pick exit status"
	assert_eq "$(cat .env)" $'A=ours\nB=2\nC=theirs' "working copy after cherry-pick"
}

# git stash --keep-index, then pop: a three-way merge of two versions of the
# secret. It used to die whenever a secret had both staged and unstaged changes.
test_merge_stash_keep_index_then_pop() {
	merge_repo json
	git checkout -q main
	printf 'A=staged\nB=2\nC=3\n' >.env
	git add .env
	printf 'A=staged\nB=2\nC=unstaged\n' >.env

	merge_driver_needs_ort stash
	git stash push -q --keep-index -m wip
	assert_eq "$(cat .env)" $'A=staged\nB=2\nC=3' "working copy while stashed"
	run git stash pop
	assert_eq "${RC}" "0" "git stash pop exit status"
	assert_eq "$(cat .env)" $'A=staged\nB=2\nC=unstaged' "working copy after stash pop"
}

# Two merges at once in one repository (two terminals, an IDE working in
# the background): the files of the one that is still running must
# survive the start of the other. Only what a dead run left behind goes.
test_merge_keeps_the_files_of_a_merge_that_is_still_running() {
	merge_repo json
	commit_env "theirs: C" $'A=1\nB=2\nC=theirs\n'
	git checkout -q main
	commit_env "ours: A" $'A=ours\nB=2\nC=3\n'

	merge_driver_needs_ort
	local gitdir running gone
	gitdir="$(git rev-parse --absolute-git-dir)"
	mkdir "${gitdir}/sops-merge.LIVE01" "${gitdir}/sops-merge.DEAD01" "${gitdir}/sops-merge.OLD001" "${gitdir}/sops-merge.NEW001"
	sleep 60 &
	running=$!
	printf '%s\n' "${running}" >"${gitdir}/sops-merge.LIVE01/pid"
	printf 'A=the other merge is still reading this\n' >"${gitdir}/sops-merge.LIVE01/ours"
	(:) &
	gone=$!
	wait "${gone}"
	printf '%s\n' "${gone}" >"${gitdir}/sops-merge.DEAD01/pid"
	touch -t 202001010000 "${gitdir}/sops-merge.OLD001"

	run git merge --no-edit theirs
	kill "${running}" 2>/dev/null || true
	assert_eq "${RC}" "0" "git merge exit status"
	assert_eq "$(cat .env)" $'A=ours\nB=2\nC=theirs' "merged working copy"
	[[ -f "${gitdir}/sops-merge.LIVE01/ours" ]] || fail "the files of a merge that is still running were removed"
	[[ -d "${gitdir}/sops-merge.NEW001" ]] || fail "the directory of a merge that is just starting was removed"
	[[ ! -e "${gitdir}/sops-merge.DEAD01" ]] || fail "what a dead run left behind is still there"
	[[ ! -e "${gitdir}/sops-merge.OLD001" ]] || fail "a directory from years ago is still there"
}

test_merge_leaves_no_plaintext_under_git_dir() {
	merge_repo json
	commit_env "theirs: C" $'A=1\nB=2\nC=theirs\n'
	git checkout -q main
	commit_env "ours: A" $'A=ours\nB=2\nC=3\n'
	merge_driver_needs_ort
	git merge -q --no-edit theirs
	assert_eq "$(ls -d .git/sops-merge.* 2>/dev/null || true)" "" "work directory removed"
	assert_eq "$(find . -maxdepth 1 -name '.merge_file_*' | wc -l | tr -d ' ')" "0" "git's own temporary files removed"
}

# ── What a killed run left behind (audit SEC-009) ────
# A merge or a re-key that was killed (kill -9, a power loss, an IDE that
# kills its git) keeps its directory under the git directory: a merge's
# holds the decrypted versions of the secret. Only the next merge removed
# it, which may be months away. install.sh and the smudge filter remove it
# too, once its process is gone; the directory of a run that is alive, or
# just starting, stays.

# runs_left_behind <git dir> : for each kind of work directory, one of a
# run that is over (with "plaintext"), one of a run that is alive, one
# without a process id yet and one from years ago. Sets LIVE_PID, the
# process that stands for the run that is alive: kill it at the end. The
# pid files hold the process id alone, as releases before 4.1.0 wrote
# them; test_merge_sweep_keeps_what_a_running_run_may_still_use writes
# those of today.
LIVE_PID=""
runs_left_behind() {
	local gone prefix
	sleep 60 &
	LIVE_PID=$!
	(:) &
	gone=$!
	wait "${gone}"
	for prefix in sops-merge sops-rekey; do
		mkdir "$1/${prefix}.DEAD01" "$1/${prefix}.LIVE01" "$1/${prefix}.NEW001" "$1/${prefix}.OLD001"
		printf '%s\n' "${gone}" >"$1/${prefix}.DEAD01/pid"
		printf 'A=what a killed run left\n' >"$1/${prefix}.DEAD01/base"
		printf '%s\n' "${LIVE_PID}" >"$1/${prefix}.LIVE01/pid"
		printf 'A=the run is still reading this\n' >"$1/${prefix}.LIVE01/ours"
		touch -t 202001010000 "$1/${prefix}.OLD001"
	done
}

# assert_swept <git dir> <who> : what runs_left_behind made, after a sweep
assert_swept() {
	local prefix
	for prefix in sops-merge sops-rekey; do
		[[ ! -e "$1/${prefix}.DEAD01" ]] || fail "$2: what a run that is over left is still there (${prefix})"
		[[ ! -e "$1/${prefix}.OLD001" ]] || fail "$2: a directory from years ago is still there (${prefix})"
		[[ -f "$1/${prefix}.LIVE01/ours" ]] || fail "$2: the files of a run that is alive were removed (${prefix})"
		[[ -d "$1/${prefix}.NEW001" ]] || fail "$2: the directory of a run that is starting was removed (${prefix})"
	done
}

test_merge_install_removes_what_a_killed_run_left_behind() {
	merge_repo json
	local gitdir
	gitdir="$(git rev-parse --absolute-git-dir)"
	runs_left_behind "${gitdir}"

	run "${TOOL}/install.sh"
	local first_rc="${RC}" first="${OUT}"
	run "${TOOL}/install.sh"
	kill "${LIVE_PID}" 2>/dev/null || true
	assert_not_contains "${OUT}" "Removed" "a second run of install.sh"
	RC="${first_rc}"
	OUT="${first}"
	assert_eq "${RC}" "0" "install.sh exit status"
	assert_swept "${gitdir}" "install.sh"
	assert_contains "${OUT}" "sops-merge.DEAD01: a merge or re-key that was killed left it behind" "install.sh names what it removed"
	assert_contains "${OUT}" "sops-rekey.DEAD01: a merge or re-key that was killed left it behind" "install.sh names what it removed"
	assert_contains "${OUT}" "sops-merge.OLD001: a merge or re-key that was killed left it behind" "install.sh names what it removed"
	assert_not_contains "${OUT}" "LIVE01" "install.sh output"
	assert_not_contains "${OUT}" "NEW001" "install.sh output"
}

test_merge_a_checkout_removes_what_a_killed_run_left_behind() {
	merge_repo json
	local gitdir
	gitdir="$(git rev-parse --absolute-git-dir)"
	runs_left_behind "${gitdir}"

	rm .env
	run git checkout -- .env
	kill "${LIVE_PID}" 2>/dev/null || true
	assert_eq "${RC}" "0" "git checkout exit status"
	assert_eq "${OUT}" "" "git checkout output"
	assert_eq "$(cat .env)" $'A=1\nB=2\nC=3' "working copy"
	assert_swept "${gitdir}" "the smudge filter"

	# Each worktree has its own git directory, and its runs make theirs
	# there: a checkout sweeps the one of its worktree.
	git worktree add ../linked -b linked >/dev/null
	cd ../linked || exit 1
	gitdir="$(git rev-parse --absolute-git-dir)"
	runs_left_behind "${gitdir}"
	rm .env
	run git checkout -- .env
	kill "${LIVE_PID}" 2>/dev/null || true
	assert_eq "${RC}" "0" "git checkout exit status in a linked worktree"
	assert_swept "${gitdir}" "the smudge filter in a linked worktree"
}

# minutes_ago <n> : the local time <n> minutes ago, as touch -t takes it
# (GNU and busybox date, then BSD date)
minutes_ago() {
	local t=$(($(date +%s) - $1 * 60))
	date -d "@${t}" +%Y%m%d%H%M 2>/dev/null || date -r "${t}" +%Y%m%d%H%M
}

# The process id decides, as long as it can be asked here. A run may block
# for hours (a prompt of gpg or of a key service left open, a laptop
# asleep): an hour alone is no reason to remove its files.
test_merge_sweep_keeps_what_a_running_run_may_still_use() {
	merge_repo json
	local gitdir live gone prefix eperm=0
	gitdir="$(git rev-parse --absolute-git-dir)"
	sleep 60 &
	live=$!
	(:) &
	gone=$!
	wait "${gone}"
	for prefix in sops-merge sops-rekey; do
		# Alive for two hours: kept.
		mkdir "${gitdir}/${prefix}.LIVE02"
		printf '%s %s %s\n' "${live}" "${HOSTNAME}" "${OSTYPE}" >"${gitdir}/${prefix}.LIVE02/pid"
		touch -t "$(minutes_ago 120)" "${gitdir}/${prefix}.LIVE02"
		# "Alive" for two days: by now that process id may be another
		# process's. Removed.
		mkdir "${gitdir}/${prefix}.LIVE03"
		printf '%s %s %s\n' "${live}" "${HOSTNAME}" "${OSTYPE}" >"${gitdir}/${prefix}.LIVE03/pid"
		touch -t "$(minutes_ago 2880)" "${gitdir}/${prefix}.LIVE03"
		# Gone, on this host: removed.
		mkdir "${gitdir}/${prefix}.DEAD02"
		printf '%s %s %s\n' "${gone}" "${HOSTNAME}" "${OSTYPE}" >"${gitdir}/${prefix}.DEAD02/pid"
		# A run of another host (a container, a second machine on a shared
		# file system): its process id means nothing here. Kept.
		mkdir "${gitdir}/${prefix}.OTHER1"
		printf '%s another-host %s\n' "${gone}" "${OSTYPE}" >"${gitdir}/${prefix}.OTHER1/pid"
		# Of another kind of system (WSL seen from Git Bash): kept.
		mkdir "${gitdir}/${prefix}.OTHER2"
		printf '%s %s another-system\n' "${gone}" "${HOSTNAME}" >"${gitdir}/${prefix}.OTHER2/pid"
		# No process id, two hours old: a merge never takes that long to
		# start; a re-key of before 4.1.0 wrote none, and may run longer.
		mkdir "${gitdir}/${prefix}.NOPID1"
		touch -t "$(minutes_ago 120)" "${gitdir}/${prefix}.NOPID1"
	done
	# A process kill -0 may not signal (another user's): running. Where
	# process 1 is one, it stands for it.
	if [[ "$(kill -0 1 2>&1)" == *"not permitted"* ]]; then
		eperm=1
		mkdir "${gitdir}/sops-merge.EPERM1"
		printf '1 %s %s\n' "${HOSTNAME}" "${OSTYPE}" >"${gitdir}/sops-merge.EPERM1/pid"
	fi

	run "${TOOL}/install.sh"
	kill "${live}" 2>/dev/null || true
	assert_eq "${RC}" "0" "install.sh exit status"
	for prefix in sops-merge sops-rekey; do
		[[ -d "${gitdir}/${prefix}.LIVE02" ]] || fail "the directory of a run alive for two hours was removed (${prefix})"
		[[ ! -e "${gitdir}/${prefix}.LIVE03" ]] || fail "a directory two days old is still there (${prefix})"
		[[ ! -e "${gitdir}/${prefix}.DEAD02" ]] || fail "what a run that is over left is still there (${prefix})"
		[[ -d "${gitdir}/${prefix}.OTHER1" ]] || fail "the directory of a run of another host was removed (${prefix})"
		[[ -d "${gitdir}/${prefix}.OTHER2" ]] || fail "the directory of a run of another system was removed (${prefix})"
	done
	[[ ! -e "${gitdir}/sops-merge.NOPID1" ]] || fail "a merge directory without a process id, two hours old, is still there"
	[[ -d "${gitdir}/sops-rekey.NOPID1" ]] || fail "a re-key directory without a process id, two hours old, was removed"
	if [[ "${eperm}" -eq 1 ]]; then
		[[ -d "${gitdir}/sops-merge.EPERM1" ]] || fail "the directory of a process kill -0 may not signal was removed"
	fi
}

# The smudge filter splits the two paths git gives it at a newline. A
# working tree whose path has one is asked for each path on its own, and
# swept all the same.
test_merge_a_checkout_sweeps_where_the_path_has_a_newline() {
	needs_file_name $'line\nbreak'
	mkdir $'line\nbreak'
	cd $'line\nbreak' || exit 1
	merge_repo json
	local gitdir
	gitdir="$(git rev-parse --absolute-git-dir && printf x)"
	gitdir="${gitdir%$'\n'x}"
	[[ "${gitdir}" == *$'\n'* ]] || fail "test fixture: no newline in ${gitdir}"
	runs_left_behind "${gitdir}"

	rm .env
	run git checkout -- .env
	kill "${LIVE_PID}" 2>/dev/null || true
	assert_eq "${RC}" "0" "git checkout exit status"
	assert_eq "$(cat .env)" $'A=1\nB=2\nC=3' "working copy"
	assert_swept "${gitdir}" "the smudge filter in a working tree whose path has a newline"
}

# The merge driver writes its result over %A only once it can read it.
# Should its work directory go while it runs (a sweep from a bash that
# cannot see its process), it fails with 129 and %A keeps what git gave
# it, instead of being emptied.
test_merge_driver_keeps_ours_when_its_work_directory_goes() {
	merge_repo json
	commit_env "theirs: C" $'A=1\nB=2\nC=theirs\n'
	git checkout -q main
	commit_env "ours: A" $'A=ours\nB=2\nC=3\n'
	# The three versions as git hands them to the driver: stored blobs.
	git cat-file blob "$(git merge-base main theirs):.env" >../base
	git cat-file blob main:.env >../ours
	git cat-file blob theirs:.env >../theirs
	cp ../ours ../ours.before
	# The driver with a clean filter that removes the work directory and
	# writes nothing. It closes its own ends of the files first: Windows
	# removes no file that is open.
	mkdir ../driver
	cp "${TOOL}/merge-driver.sh" "${TOOL}/lib.sh" ../driver/
	cat >../driver/clean-filter.sh <<'EOF'
#!/usr/bin/env bash
exec 0<&- 1>&-
rm -rf "$(git rev-parse --absolute-git-dir)"/sops-merge.*
exit 0
EOF
	chmod +x ../driver/merge-driver.sh ../driver/clean-filter.sh

	run ../driver/merge-driver.sh ../base ../ours ../theirs 7 .env
	assert_eq "${RC}" "129" "merge driver exit status"
	assert_contains "${OUT}" "cannot read the merged .env" "merge driver message"
	cmp ../ours ../ours.before || fail "%A changed: $(head -c 80 ../ours)"
}
