# Releasing

Every release is a signed tag on `main`. Its notes are the same in `CHANGELOG.md` and on the [releases page](https://github.com/realsby/sops-git-filters/releases).

## 1. Fixes first

Every change comes in a pull request of its own, merged when its checks are green and its review is done. Each one says what the CHANGELOG should say about it: under `## Unreleased`, or in its description for the release pull request to add. The release pull request changes only the version and the CHANGELOG, as below.

The version follows what users meet:

- major: something stops working or needs a step from the user (v4.0.0: `install.sh` needs `sops` 3.12.1 or newer);
- minor: something new;
- patch: fixes, tests, CI, documentation.

## 2. The release pull request

A branch `release/vX.Y.Z` from `main`, titled "Release vX.Y.Z", with three commits:

1. `lib: version X.Y.Z`: `SGF_VERSION` in `lib.sh`.
2. `README, pre-commit manifest: examples name vX.Y.Z`: the tag in the README's update steps (installation option A), in its pre-commit example (option C), in "Checking a release tag" and, from v4.1.0 on, in its two examples of the guard in CI (`realsby/sops-git-filters@vX.Y.Z`, `git clone --branch vX.Y.Z`), and the `rev:` of the example at the top of `.pre-commit-hooks.yaml`.
3. `CHANGELOG: vX.Y.Z is released on YYYY-MM-DD`: `## Unreleased` becomes `## vX.Y.Z — YYYY-MM-DD`. Below it go the link `[All changes since vA.B.C](https://github.com/realsby/sops-git-filters/compare/vA.B.C...vX.Y.Z)` and a few words on who should update. Every update needs `install.sh` again in every clone: say so.

`tests/run.sh examples` fails when one of these copies names another version than `lib.sh`.

Merge it with a merge commit when every check is green, Windows included, and the review is done (a comment `@greptileai` on the pull request asks for one).

## 3. Tag and release

Wait for the `tests` run of the merge commit on `main`, and go on only when it is green:

```sh
commit="$(gh pr view <number> --json mergeCommit --jq .mergeCommit.oid)"
gh run list --workflow tests.yml --commit "${commit}"
```

Then tag that commit. The tag name comes from `lib.sh`, so it cannot differ from the version the scripts report:

```sh
git fetch origin
version="v$(git show "${commit}:lib.sh" | sed -n 's/^SGF_VERSION="\(.*\)"$/\1/p')"
git tag -s "${version}" -m "${version}" "${commit}"   # annotated, signed (an SSH key: gpg.format=ssh)
git push origin "${version}"
```

A pushed `v*` tag cannot be moved or deleted (a ruleset forbids both). Check the commit and the name before the push.

Publish the release with the CHANGELOG section as its notes:

```sh
git show "${commit}:CHANGELOG.md" |
  awk -v h="## ${version} — " 'index($0, h) == 1 { p = 1; next } /^## / { p = 0 } p' >notes.md
gh release create "${version}" --verify-tag --title "${version}" --notes-file notes.md
```

## Also

- **The action is a public interface.** Workflows of other repositories run `action.yml` by the name of this repository. Its input (`working-directory`) and what a failed step means (the guard blocked, or could not finish its check) stay the same within a major version; a new input needs a default that keeps the old behaviour.
- **A security fix** goes under `### Security` in the CHANGELOG and gets a GitHub security advisory (Security, Advisories) that names the affected and the fixed versions, as `SECURITY.md` promises. Publish it together with the release.
- **Job names are required checks.** The required status checks of `main` (the ruleset "main") list job names of `.github/workflows/tests.yml`, and these names hold the runner image, the `sops` version and the Alpine version, for example `tests (macos-15, sops 3.13.3, pq)` or `tests (Alpine 3.24, busybox awk, classic)`. When a pull request changes one of them, put the new names on the list and take the old ones off before it is merged. A check on the list that no job reports any more holds back every pull request; a job whose new name is not on the list can fail without holding back anything.
