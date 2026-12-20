# sops-git-filters

[![Greptile: The War on Bugs](https://www.greptile.com/badge.svg)](https://www.greptile.com/?utm_source=oss_badge&utm_medium=readme&utm_campaign=greptile_for_open_source)

Git clean/smudge filters that encrypt your secrets with [SOPS](https://github.com/getsops/sops), in the style of git-crypt.

Files you list in `.gitattributes` are plaintext in your working tree and SOPS-encrypted in git. You edit `.env` as usual, git stores ciphertext, and `git diff` still shows readable changes.

```
git pull / checkout   →  decrypted automatically   (smudge filter)
git add / commit      →  encrypted automatically   (clean filter)
git diff / log -p     →  shows plaintext changes   (textconv)
git merge / rebase    →  merges the plaintext      (merge driver, opt-in)
git commit            →  guarded by a pre-commit hook that blocks
                         plaintext from ever reaching history
```

The tool is a few small bash scripts, with no daemon, no gpg and no key format of its own. Keys are whatever SOPS supports (age, AWS/GCP/Azure KMS, Vault, PGP), so multi-recipient and break-glass keys come with SOPS.

## Contents

- [Why this exists](#why-this-exists)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Setup walkthrough](#setup-walkthrough)
- [Storage formats: json vs dotenv](#storage-formats-json-vs-dotenv)
- [Onboarding a teammate / a new machine](#onboarding-a-teammate--a-new-machine)
- [Checking a clone](#checking-a-clone)
- [The pre-commit guard](#the-pre-commit-guard)
- [The guard in CI](#the-guard-in-ci)
- [Merging secrets](#merging-secrets)
- [Changing recipients (re-key)](#changing-recipients-re-key)
- [When sops cannot decrypt: preflight and recovery](#when-sops-cannot-decrypt-preflight-and-recovery)
- [Allowed key services](#allowed-key-services)
- [Downgrading and removing](#downgrading-and-removing)
- [Security model](#security-model)
- [Repository policy](#repository-policy)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Tests](#tests)

## Why this exists

Running `sops` by hand (`sops encrypt`, edit, `sops decrypt`) works until someone commits the decrypted file. Git clean/smudge filters automate those steps, but a naive filter setup has four problems, and this repo handles each of them:

1. **SOPS is not deterministic.** Encrypting the same plaintext twice gives different ciphertext (a fresh IV every run). With a naive clean filter, git sees every SOPS file as "modified" after every checkout, forever. `clean-filter.sh` decrypts what is already stored and reuses the existing ciphertext byte for byte when the plaintext is unchanged, so there are no false diffs.

2. **Filters that "fail open" leak secrets.** Many setups pass plaintext through when SOPS isn't configured, so one missing `.sops.yaml` silently commits your secrets. Here the clean filter fails hard (and `filter.sops.required=true` makes git abort the `git add`), and a pre-commit guard independently checks every SOPS-managed blob in the index and rejects one that is not a complete SOPS document with every value encrypted.

3. **Absolute paths in `.git/config` rot, and scripts in the working tree can be swapped.** Move or rename the repo directory and a naively configured filter breaks. Some of those breakages are *silent*, and the next `git add` stages plaintext. A filter that lives in the working tree is also replaced by whatever branch you check out. `install.sh` puts a private copy of the scripts under `.git/` and writes filter commands that find it when they run (`"$(git rev-parse --git-common-dir)"/sops-git-filters/...`). There is no path to rot, the commands are the same in every worktree, and no checkout can change the code that sees your plaintext. The guard catches anything that slips through.

4. **Fresh clones hold ciphertext.** Filters live in `.git/config`, which is not cloned, so files checked out before setup are raw ciphertext in the working tree. `install.sh` detects and decrypts them in place (only when the working copy is byte-identical to the stored blob, so local edits are never overwritten).

The clean filter compares against the index, not HEAD, so the stash/unstash cycle of [pre-commit](https://pre-commit.com) does not corrupt staged files or cause stash-pop conflicts.

## How it works

Git runs a filter on every file that `.gitattributes` marks `filter=sops`: the clean filter when it reads the file from the working tree to store it, the smudge filter when it writes the file back.

```mermaid
flowchart LR
    WT["Working tree<br/>.env in plaintext"]
    GIT["Index and object store<br/>.env as SOPS ciphertext"]
    REMOTE["Remote<br/>ciphertext only"]
    WT -- "git add: clean-filter.sh" --> GIT
    GIT -- "checkout, pull: smudge-filter.sh" --> WT
    GIT -- "git push" --> REMOTE
```

`git diff` and `git log -p` show plaintext changes: `diff.sops.textconv` is `cat`, and git passes the blobs it compares through the smudge filter first (see [Troubleshooting](#troubleshooting), "Why is `diff.sops.textconv` set to `cat`?").

Git does not run these scripts from your checkout of the tool. `install.sh` copies the ones git needs (`clean-filter.sh`, `smudge-filter.sh`, `merge-driver.sh`, `harden-permissions.sh` and `lib.sh`) into `sops-git-filters/` inside the git directory, and the filter, the merge driver and the hooks name that copy. **After an update of the tool, nothing changes until `install.sh` has run again**; the installed copy prints a line when it sees a newer version in the checkout. See [Security model](#security-model) for the reason.

### The smudge filter

`smudge-filter.sh` first reads which key services the stored blob names, and stops when the clone does not allow one of them: `sops` is not started ([Allowed key services](#allowed-key-services)). After that it is one `sops decrypt` (the plaintext goes from `sops` straight to git). When that fails, it adds what to check for the kinds of key the file names and exits non-zero: git stops, and nothing is written in place of the secret. `install.sh` writes the storage format into the smudge command. The filter cannot read `.sops-filter.conf` itself, because in a new working tree git checks `.env` out before that file.

### The clean filter

```mermaid
flowchart TD
    IN["git add .env"] --> A{"sops on PATH and<br/>.sops.yaml present?"}
    A -- no --> FAIL["exit non-zero:<br/>git aborts"]
    A -- yes --> C{"same question answered<br/>in the last 10 minutes?"}
    C -- yes --> AGAIN["the same answer again,<br/>without sops"]
    C -- no --> S{"stored version in<br/>the index or HEAD?"}
    S -- no --> ENC["sops encrypt"]
    S -- yes --> DEC["sops decrypt<br/>the stored blob"]
    DEC -- fails --> FAIL
    DEC -- "same plaintext" --> REUSE["the stored blob,<br/>unchanged"]
    DEC -- "plaintext changed" --> ENC
    ENC --> CHK{"every value<br/>encrypted?"}
    CHK -- no --> FAIL
    CHK -- yes --> NEW["the new ciphertext"]
```

What `clean-filter.sh` does on every `git add`, step by step:

1. No `sops` on PATH, or no `.sops.yaml`: **exit non-zero, and git aborts the add.** Plaintext is never stored.
2. The input already is a SOPS document. If it is the ciphertext git holds (the stored blob of step 4, byte for byte or with CRLF line endings that `core.autocrlf` added: a working copy that was never decrypted), the filter stores that blob **unchanged**, with no key and no call to `sops`. Any other SOPS document must **decrypt with your keys**, or the add fails: a copy from another project, encrypted for that project's keys, or a forged one. One that names a key service the clone does not allow is refused before `sops` starts ([Allowed key services](#allowed-key-services)). Its plaintext then goes on to step 3 like any edit, so it is encrypted for the recipients in `.sops.yaml` and does not keep its own. Nothing is encrypted twice.
3. The file is new (not in the index or HEAD): encrypt it.
4. The file exists: decrypt the stored blob and compare the plaintexts.
   - The stored blob names a key service the clone does not allow: **exit non-zero**, before `sops` starts.
   - It cannot be decrypted (no key, expired cloud session): **exit non-zero** with the `sops` error. The filter never re-encrypts blindly.
   - Identical: output the **existing** ciphertext. There is no new IV, so there is no false diff.
   - Different: re-encrypt, for the keys `.sops.yaml` names now. When they are not those of the stored version, one line names the keys added and removed. A name of more than 200 characters (a post-quantum age recipient) is printed as its first 24 and last 8 characters and its length.
   - A run of the last 10 minutes answered the same question: give its answer again, without `sops` (see [What the clean filter remembers](#what-the-clean-filter-remembers)).
5. Whatever `sops` returned is checked before git gets it: it must be a SOPS document with every value encrypted, and name no key service outside the list of the clone. If it is not, **exit non-zero**. (A creation rule with `encrypted_regex` and the like, or an old `sops`, can leave content in clear inside a valid-looking envelope.)

`SOPS_FILTER_FORCE_REENCRYPT=1` skips the comparison in step 4 and always re-encrypts (a storage-format change, fresh data keys). It acts on every run of the filter in the git command it is set on, not only on the file you mean: git runs the filter for each managed file it checks again (one whose timestamp changed, or one it cannot trust its timestamp for). So set it on `git add` and commit without it: `SOPS_FILTER_FORCE_REENCRYPT=1 git add <file>`, then `git commit`. `git add <file>` stages that file only. On `git commit -a` the variable re-encrypts every managed file the commit checks again, and unchanged secrets are committed with new ciphertext: a diff nobody made. On a plain `git commit` it stages nothing new, and the extra runs cost only calls to `sops`.

### What the clean filter remembers

Git cannot tell whether a SOPS-managed file changed without running the clean filter, and it runs the filter again each time it looks at a secret with uncommitted changes. Each run used to decrypt the stored version and encrypt the edit: with a key service (AWS KMS, GCP KMS, Azure Key Vault, Vault) that is two requests every time, and a new ciphertext every time ([issue #21](https://github.com/realsby/sops-git-filters/issues/21)). So a run now remembers its answer for 10 minutes, and a later run asked the same question gives the same answer without `sops`. Calls to `sops` for one secret with an edit that keeps its size, measured with git 2.54:

| Command | Before (decrypt / encrypt) | Now |
|---|---|---|
| first `git status` after the edit | 1 / 1 | 1 / 1 |
| each further `git status` | 1 / 1 | 0 / 0 |
| `git diff` | 3 / 2 | 1 / 0 (the stored version, for the text of the diff) |
| `git diff --stat` | 2 / 2 | 0 / 0 |
| `git add`, `git commit -a` | 1 / 1 | 0 / 0 |

`git status`, `git diff` and `git add` now see the same ciphertext for the same edit, and `git add` stores it.

- **The question** is everything that decides what the filter returns: the plaintext, the stored version (its object id), the path, the storage format, the text of `.sops.yaml`, the `SOPS_*` variables and the version of this tool. A change to any of them makes a new question, so a recipient added to `.sops.yaml` takes effect at the next run, as before.
- **There are two answers.** *Unchanged* is the stored version. It is remembered only after a decrypt showed it, so a run never skips a decrypt that never worked (a file `git add` encrypted for a rule you are not a recipient of still fails at the next check). *Changed* is a blob this filter encrypted a moment ago. The filter writes it into the object store itself (ciphertext; `git status` does not keep what the filter returns), and before it is given again it must still be there and pass the same check as a new encryption. It is remembered only when `.sops.yaml` still holds the text of the question after `sops` returned: `sops` reads the file itself a moment later, and an edit or a checkout in between can give the blob the recipients of other rules.
- **On disk**, in `.git/sops-git-filters/cache/` (the common git directory, mode `0700`, files `0600`), there is a random key made at the first use, and one small file per answer holding an object id and two halves of an HMAC-SHA256 of the question under that key. There is no plaintext, and no plain hash of it (a hash of a short password can be tested against guesses offline; the HMAC cannot be without the key). An entry is not used after 10 minutes, and the filter removes old ones (it looks once every 10 minutes, when it runs); at most 512 are kept. The encrypted blobs the filter wrote into the object store are unreferenced objects, which `git gc` removes in its time, as it does those of a `git add` that was undone.
- **It needs** `sha256sum`, `openssl` or `shasum` on PATH (the HMAC is computed from a plain SHA-256, so that its key is never an argument of a process), and `od` and `/dev/urandom` for the key. Without them, and when the directory or the key is a symlink, belongs to someone else or is open to the group or others, the filter works as before, without the cache. It does the same with `SOPS_FILTER_FORCE_REENCRYPT=1` (which asks for a new encryption), and when the filter is run by hand outside the top of the working tree.
- **To turn it off**, set `SOPS_FILTER_CACHE=0` in the environment of git (your shell profile, or the environment your editor runs git in). To clear it, delete the directory.

### At commit time: the guard

The clean filter is the first check. `encryption-guard.sh`, run as the pre-commit hook, checks the index again on its own, with no keys and without the filter:

```mermaid
flowchart LR
    ADD["git add"] -- "clean filter" --> IDX["Index"]
    IDX --> COMMIT["git commit"]
    COMMIT --> G{"encryption-guard.sh<br/>pre-commit hook"}
    G -- "all checks pass" --> OK["commit is made"]
    G -- "any check fails" --> BLOCK["commit blocked"]
```

It blocks the commit when:

- a file in the index with `filter=sops` (in the attributes the commit carries) is not a complete SOPS document in the storage format: plaintext, a value in clear, an extra key, a NUL byte;
- `.sops.yaml` is missing while SOPS-managed files are tracked;
- `$GIT_DIR/info/attributes` sets `filter` to anything but `sops`, or sets or redefines a macro, or that file, `core.attributesFile` or the system attributes file defines a macro that does;
- it cannot list the index, read the attributes or read a blob.

For a merge that needs no manual step git runs the pre-merge-commit hook, not the pre-commit hook: install the guard as both. `--no-verify` skips both, and neither runs for a fast-forward, nor for a rebase, a cherry-pick, a revert or a `git am` that needs no manual step: run the guard in CI too. Details are under [The pre-commit guard](#the-pre-commit-guard).

### When two branches change a secret

With `merge=sops` on a path, git hands the three versions of a conflicting secret to `merge-driver.sh` instead of merging the ciphertext:

```mermaid
flowchart TD
    M["merge, rebase, cherry-pick<br/>or stash pop:<br/>both sides changed .env"] --> D["merge-driver.sh decrypts<br/>base, ours and theirs"]
    D -- "cannot decrypt" --> STOP["merge fails,<br/>nothing changed"]
    D --> MF["git merge-file<br/>on the plaintext"]
    MF -- "merged" --> E["clean-filter.sh<br/>encrypts the result"]
    MF -- "conflict, json format" --> EM["clean-filter.sh encrypts<br/>the result with its markers"]
    MF -- "conflict, dotenv format" --> KEEP["our version kept,<br/>conflict reported"]
    E --> DONE["merge goes on"]
    EM --> CONF["conflict: the working copy<br/>shows the markers in plaintext"]
```

The decrypted versions sit in a private directory under `.git/` while the driver runs. See [Merging secrets](#merging-secrets).

### What install.sh sets up

```mermaid
flowchart LR
    INST["install.sh<br/>in your checkout of the tool"]
    subgraph gitdir [".git/ (the common git directory)"]
        COPY["sops-git-filters/<br/>the five scripts git runs"]
        CFG["config<br/>filter.sops.*, diff.sops.*, merge.sops.*,<br/>sops-git-filters.allow"]
        HOOKS["hooks/<br/>five permission hooks"]
    end
    INST -- copies --> COPY
    INST -- writes --> CFG
    INST -- writes --> HOOKS
    CFG -. "commands run" .-> COPY
    HOOKS -. "run harden-permissions.sh" .-> COPY
```

`install.sh` checks `sops` (3.13.0 or newer) and stops on a `filter.sops.process` setting from another git config file. It copies `lib.sh`, `clean-filter.sh`, `smudge-filter.sh`, `merge-driver.sh` and `harden-permissions.sh` into `.git/sops-git-filters/`, and writes the filter, diff and merge settings into `.git/config` (`filter.sops.clean`, `filter.sops.smudge`, `filter.sops.required=true`, `diff.sops.textconv=cat`, `merge.sops.driver` and others), plus `core.trustctime=false` unless you set that yourself. On its first run in a clone it also writes `sops-git-filters.allow`, the list of key services that `sops` may contact there: those the secrets of the default branch name ([Allowed key services](#allowed-key-services)). Then it decrypts the working copies that still hold the ciphertext git holds (a fresh clone), runs `harden-permissions.sh` once and writes the five permission hooks (see [File modes](#file-modes)). It exits 3 when something is left to do (see [Setup walkthrough](#setup-walkthrough)). `check.sh` compares a clone with all of this and changes nothing (see [Checking a clone](#checking-a-clone)).

### File modes

`harden-permissions.sh` closes the mode gap the smudge filter leaves. Git stores only the executable bit, so a decrypted secret lands with your umask: `0644` on a default workstation. `install.sh` runs the script once and installs five hooks that re-run it (`post-checkout`, `post-merge`, `post-rewrite`, `post-applypatch`, `post-commit`), so private keys and kubeconfigs are `0600` again after a checkout, pull, merge, rebase, cherry-pick, revert, `git am` and commit. When `install.sh` decrypts the working copies of a fresh clone, it writes the plaintext into a new file of mode `0600` that takes the place of the working copy, with its group, so no other user can read it, not even one who opened the file before, and a `SOPS_FILE_MODE` such as `640` opens it to the group of the working copy (the group a setgid directory gives its files); when `harden-permissions.sh` fails, `install.sh` exits 3. A hook file that is already there is replaced only when it is, byte for byte, one that `install.sh` wrote (this release or an earlier one). Any other, including one of these with a line added by hand, is left alone, and `install.sh` prints the line to add to it. A few commands run no hook (`git stash`, `git stash pop`, `git reset --hard`): see [Limitations](#limitations) and [Security model](#security-model).

## Requirements

- `git` ≥ 2.18, `bash` ≥ 3.2 (macOS stock bash is fine). The newest git feature the scripts use is `git config --type=path` (2.18); the `attr:` pathspec and `git rev-parse --absolute-git-dir` need 2.13, and `git add --renormalize`, which the messages tell you to run, 2.16. CI runs the tests with git 2.18 and with the current git of its Ubuntu, macOS and Windows runners. Four things need a newer git:
  - **The merge driver** (`merge=sops`, see [Merging secrets](#merging-secrets)) needs git 2.34 for `git merge`, `rebase`, `cherry-pick` and `revert`, and git 2.37 for `git stash pop` and `apply`. Older git merges with its "recursive" strategy, which runs the clean filter again on the file the driver merged. Encryption is randomized, so that gives other ciphertext than the driver's, and git stops: `add_cacheinfo failed to refresh for path '.env'; merge aborting`. The merged plaintext is then in the working tree, uncommitted, and no merge is in progress; `git checkout -- <file>` gets your version back. From those versions on git merges with the "ort" strategy, which does not check the file again.
  - **The permission hook after `git cherry-pick` and `git revert`** runs from git 2.25 on. Older git runs no hook after them, and the file keeps your umask mode until the next checkout, merge or commit.
  - **The guard before a merge commit** (the pre-merge-commit hook, see [The pre-commit guard](#the-pre-commit-guard)) runs from git 2.24 on. Older git runs no hook for a merge that needs no manual step.
  - **[`prek`](https://github.com/j178/prek) as the hook runner** needs git 2.28 from prek 0.5.4 on: it runs `git diff --no-relative`, and with older git every commit through it stops with `invalid option`.
- [`sops`](https://github.com/getsops/sops) ≥ 3.13.0 on PATH. `install.sh` refuses older versions, for three reasons. Before 3.13.0, `sops` does not keep to the Vault addresses a clone allows (`SOPS_HC_VAULT_ALLOWLIST`, see [Allowed key services](#allowed-key-services)): the `.sops.yaml` of a branch you checked out could make it send your Vault token to an address of that file's choice. `sops` 3.11.0 cannot decrypt with a post-quantum age key, and one such key in a key file makes it fail with every other key in that file too. And up to 3.10.2, `sops` stores the whole file in clear when the matching `.sops.yaml` rule uses `encrypted_regex`, `unencrypted_regex`, `encrypted_suffix` or `unencrypted_suffix`. Tested up to 3.13.3. The checks accept only the metadata fields `sops` writes up to that release: if a later `sops` adds a field, its documents are refused (never let through) and the message names the field. Update this tool then.
- A SOPS key backend: [age](https://github.com/FiloSottile/age) (simplest; 1.3.0 or newer to make a post-quantum key), or any KMS SOPS supports

## Installation

Pick one:

### A. Git submodule (recommended: pinned version, easy updates)

```sh
git submodule add https://github.com/realsby/sops-git-filters.git utilities/sops-git-filters
./utilities/sops-git-filters/install.sh
```

Updating later: check out the latest release tag, not `main` (`main` is where the work between two releases happens):

```sh
git -C utilities/sops-git-filters fetch --tags origin
git -C utilities/sops-git-filters -c gpg.ssh.allowedSignersFile="$HOME/.config/git/sops-git-filters.allowed_signers" verify-tag v4.1.0
git -C utilities/sops-git-filters checkout v4.1.0     # the latest tag on the releases page
git add utilities/sops-git-filters && git commit -m "sops-git-filters v4.1.0"
./utilities/sops-git-filters/install.sh
```

The second line checks that the tag is signed with the release key: see [Checking a release tag](#checking-a-release-tag) for the file it reads. Read the [release notes](https://github.com/realsby/sops-git-filters/releases) first; they list what behaves differently ([CHANGELOG.md](CHANGELOG.md) holds the same text). Every clone needs `git submodule update --init`, and `install.sh` once more after an update. Put both in your setup task (see below). Do not skip the last line of the update: git runs the copy that `install.sh` put under `.git/`, so a clone where it has not run again still runs the old version. That copy says so on stderr ("git runs the installed copy, version …") when it sees a newer version in the checkout. `./utilities/sops-git-filters/check.sh` tells for sure: it compares the installed copy with the checkout byte for byte and exits 1 when they differ (see [Checking a clone](#checking-a-clone)).

### B. Vendored copy (no submodule mechanics)

Copy every `*.sh` file (`clean-filter.sh`, `smudge-filter.sh`, `install.sh`, `encryption-guard.sh`, `harden-permissions.sh`, `merge-driver.sh`, `rekey.sh`, `preflight.sh`, `check.sh`, and `lib.sh`, which the others load) into your repo (e.g. `utilities/sops-git-filters/`), keep them executable, run `install.sh`. You own updates, and after each one `install.sh` has to run again in every clone.

Copy [`.gitattributes`](.gitattributes) into the same directory too. It holds one rule, `*.sh text eol=lf`, and an attributes file in a directory applies to the files below it. Without it, a clone made with `core.autocrlf=true` (the default of Git for Windows) gets the scripts with CRLF line endings, and bash cannot run them: `env: bash\r: No such file or directory`, from `install.sh`, and from the guard as a pre-commit hook, which then stops every commit. A clone that already has them with CRLF gets LF once they are written again: delete the `*.sh` files and run `git checkout -- utilities/sops-git-filters/`. The submodule (A) and the clone the pre-commit framework makes (C) read the file from this repository and need nothing.

### C. Guard only, via pre-commit remote

If you only want the commit-time guard (e.g. filters are managed some other way):

```yaml
# .pre-commit-config.yaml
default_install_hook_types: [pre-commit, pre-merge-commit]
repos:
  - repo: https://github.com/realsby/sops-git-filters
    rev: v4.1.0
    hooks:
      - id: sops-encryption-guard
        stages: [pre-commit, pre-merge-commit]
```

This does **not** install the clean/smudge filters: files are not encrypted automatically, but plaintext commits are blocked. With `stages` and `default_install_hook_types` as above, `pre-commit install` installs the guard as the pre-merge-commit hook too, so a merge that needs no manual step is checked as well. Without `default_install_hook_types`, only the pre-commit hook is installed. The `stages` line is needed with a tag whose manifest names `pre-commit` only (v4.0.1 and older). Other hooks without `stages` then run before a merge commit too: see [The pre-commit guard](#the-pre-commit-guard).

### Checking a release tag

Release tags are signed with an SSH key from v3.1.0 on; v3.0.0 and older are not signed. `install.sh` decides which code git runs from then on, so check the tag before you run it. This needs git 2.34 or newer.

Save the public key once, in a file outside the checkout of the tool, where no checkout can change it:

```sh
mkdir -p ~/.config/git
echo 'sops-git-filters ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDDexNF+xoLCYoeZBEOuO9xCU88vQs4oPRTKDhKJnJRPsi/SgLxexALLUjLsuIP12lAChcDdVI6GotzDH/RsbViL8YIZcyvuGd4HltXDjke4KbUFpAQNoGdDAGRUwKY7qycNILyVLj2SeXU9/D9H+4tCnHpRrfp8mvHobi8ew/BQl6MP/qQaL3yKuxnVFUpRk+vf2/nLG8MNuwnH3Jp/pYENtv9cwBXxV+uqbidutB1bMcwssNB8dWo0A5fgV/E8i8aCwu2qqhGbDusuZRR19fodtL/QpSOrYpcegcn8gJAFc6u4rjrwBIGrKyiezyvMt8PglbNR0h0lRikHVMMy0t3iuBiff0cE4VN3GG2IJnZEs5lGMZOge3Qv/5TP9lyEZ4tArx1rdtUnuVnjnMUjQ5FhWVB69PojnUfUpP1qox40DYsTvqohhVrEAleNBqC/C6RoZgzuOwcnZTL9LVLnRQLiuelIgtWs1k5cwntgkwv1hZo7xIHnN/35XE9/zqS4Mc=' >~/.config/git/sops-git-filters.allowed_signers
```

The first word only names the key in git's messages. Do not take the key from this README alone: it is the signing key of the GitHub account that publishes the releases, listed at <https://api.github.com/users/realsby/ssh_signing_keys>, and `ssh-keygen -lf ~/.config/git/sops-git-filters.allowed_signers` must print the fingerprint `SHA256:WJAOPWhkgbNoQG3TkXlo80RLUFJOOYefxGdImDh5PVo`.

Then check each new tag before you use it: in the submodule (option A), or in a clone of this repository before you copy its scripts (B) or name it as `rev` (C):

```sh
git -C utilities/sops-git-filters -c gpg.ssh.allowedSignersFile="$HOME/.config/git/sops-git-filters.allowed_signers" verify-tag v4.1.0
```

A good tag prints `Good "git" signature for sops-git-filters with RSA key SHA256:WJAOPWhkgbNoQG3TkXlo80RLUFJOOYefxGdImDh5PVo` and exits 0. Anything else means: do not use that tag, and report it as [SECURITY.md](SECURITY.md) says. Mind that a tag signed with another key also starts with `Good "git" signature`, then names no one (`with ED25519 key ...`), prints `No principal matched.` and exits 1; a tag without a signature prints `no signature found`. `git tag -v`, with the same `-c` option, is the same check. The pre-commit framework (option C) checks out the `rev` you name without checking a signature.

## Setup walkthrough

Five steps, from nothing to encrypted secrets. All files go in the root of **your** repo.

**1. Create a key** (age shown; any SOPS backend works):

```sh
# Linux
mkdir -p ~/.config/sops/age && age-keygen -pq -o ~/.config/sops/age/keys.txt
# macOS
mkdir -p "$HOME/Library/Application Support/sops/age" && age-keygen -pq -o "$HOME/Library/Application Support/sops/age/keys.txt"
# Public key: age1pq1abc... ← goes into .sops.yaml
```

`-pq` makes a post-quantum key: its public key starts with `age1pq1` and has about 2,000 characters. The flag needs age 1.3.0 or newer; an older `age-keygen` stops with an error. For an X25519 key (`age1...`, 62 characters), run `age-keygen -pq=false -o ...` instead (age before 1.3.0 has no such flag and makes X25519 keys only). Always write the flag: without it, the kind of key depends on the version, and from age 1.4.0 on a plain `age-keygen` writes a post-quantum key.

A file is only as strong against a quantum computer as its weakest recipient. `sops` encrypts the same data key for each recipient, so one post-quantum recipient next to an X25519 one adds nothing: to get the protection, replace every X25519 recipient of that rule (see [Changing recipients](#changing-recipients-re-key)). The versions already in git history keep the recipients they had. `sops` does accept the two kinds in one file; the `age` program refuses to mix them.

`sops` looks for the key in those two places by default. On macOS it does **not** read `~/.config/sops/age/keys.txt` unless `XDG_CONFIG_HOME` is set. A key anywhere else needs `export SOPS_AGE_KEY_FILE=/path/to/keys.txt` in your shell profile. Get this wrong and encryption still works (it needs only the public key in `.sops.yaml`) while every decryption fails.

**2. Create `.sops.yaml`** (see [`examples/sops.yaml`](examples/sops.yaml)):

```yaml
creation_rules:
  - path_regex: \.env(\.[^/]+)?$     # .env, .env.local, prod.env
    key_groups:
      - age:
          - age1pq1abc...       # you
          - age1pq1xyz...       # break-glass key, stored offline
```

**3. Mark files in `.gitattributes`** (see [`examples/gitattributes`](examples/gitattributes)):

```
.env           filter=sops diff=sops merge=sops -text
.env.*         filter=sops diff=sops merge=sops -text
*.env          filter=sops diff=sops merge=sops -text
.env.example   !filter !diff !merge !text
```

A pattern without a slash matches at every depth. The wildcards also cover `.env.local`, `.env.production` and `prod.env`: a name that a hand-written list misses is committed in plaintext without a word, and the wildcards rule that out for the usual names of a dotenv file (not for every copy, see below). Their price is the last line, which takes a template without secrets out again (it must come after the others; `!` and not `-`, because `-diff` would make git treat the file as binary). `-text` keeps git from converting line endings, see [`core.autocrlf`](#storage-formats-json-vs-dotenv) below. A template you forget to list is stored encrypted, which is harmless. The rule in `.sops.yaml` must match the same names. `git archive` runs the smudge filter as a checkout does, so in a clone with the filters and your keys an archive holds the secrets in clear: add `export-ignore` to the lines to leave those files out of every archive (see [`examples/gitattributes`](examples/gitattributes)).

The wildcards still miss copies that editors, tools and people make under other names. None of these matches the four lines, so `git add -A` stages them in plaintext, and the guard lets them through: it checks only the paths that have `filter=sops`.

- `.env~` (a backup that Emacs or Vim writes) and `#.env#` (an Emacs auto-save file)
- copies made by hand: `.env-2026-11-24`, `.env_backup`, `env`, `env.production.txt`
- what `git mergetool` writes next to `.env.production` and `prod.env`: `.env_LOCAL_1234.production` and its `_REMOTE_`, `_BASE_` and `_BACKUP_` siblings, and the backup `prod.env.orig` (see [Merging secrets](#merging-secrets))

(`.env.bak`, `.env.orig` and `.env.swp` match `.env.*` and go through the filter; a Vim swap file then fails `git add`, as it holds NUL bytes.) Keep the editor and merge-tool files out of git in `.gitignore`, and give a copy you keep a name the patterns cover (`.env.2026-11-24`, not `.env-2026-11-24`):

```
*~
\#*#
*.orig
*.swp
*_LOCAL_*
*_REMOTE_*
*_BASE_*
*_BACKUP_*
```

The backslash is needed: a line that starts with `#` is a comment.

`merge=sops` is optional but you want it as soon as two branches can change the same secret: see [Merging secrets](#merging-secrets).

**4. (Optional) choose a storage format** in `.sops-filter.conf` (see the next section). Skip it to store as JSON.

**5. Install the filters and stage your secrets:**

```sh
./utilities/sops-git-filters/install.sh
git add .sops.yaml .gitattributes .sops-filter.conf utilities/sops-git-filters
git add .env            # ← encrypted transparently; check with: git show :.env
git commit
```

Verify before your first push: `git show :.env` must print SOPS ciphertext (`ENC[AES256_GCM,...`), never plaintext.

**With a key service in `.sops.yaml`** (AWS KMS, GCP KMS, Azure Key Vault, Vault), allow it in this clone before the first `git add` of a secret: `install.sh` has just written a list that allows none, because no secret is committed yet, and the clean filter refuses what `sops` returns until the list holds the key service. The message prints the line; for a KMS key it is `git config --local --add sops-git-filters.allow 'kms arn:aws:kms:eu-central-1:123456789012:key/…'`. A clone made later needs no such step: its first `install.sh` takes the key services from the secrets of the default branch. See [Allowed key services](#allowed-key-services).

**Wire it into your setup task** so that a new clone needs one command (example for [mise](https://mise.jdx.dev); Makefiles and justfiles work the same way):

```toml
[tasks.setup]
run = """
git submodule update --init utilities/sops-git-filters
pre-commit install -t pre-commit -t pre-merge-commit
./utilities/sops-git-filters/install.sh
./utilities/sops-git-filters/check.sh
"""
```

`install.sh` exits 3 when the filters and hooks are installed but something is left to do: files it could not decrypt (no key, expired cloud session), files it did not decrypt because the working copy is reached through a symbolic link or a hard link or could not be replaced, files tracked in plaintext, files that name a key service the clone does not allow, a storage-format change that is not finished, file modes that `harden-permissions.sh` could not tighten, or a line in an attributes file that no commit carries that can change which files are encrypted (see [The pre-commit guard](#the-pre-commit-guard)). It prints which. A setup task that should carry on in that case can run `./utilities/sops-git-filters/install.sh || [ $? -eq 3 ]`. Exit status 1 means the filters were not set up (sops missing or too old, a bad `.sops-filter.conf`, a `filter.sops.process` setting outside `.git/config`, ...) and the repository is as it was, except that one whose filters were set up before gets `filter.sops.required=true` back, so that a failing filter still stops git. Two exits 1 come later. By then `.git/config` holds the new settings and `.git/sops-git-filters/` the scripts, but no hooks were installed. With the message "another git config file overrides the filter settings", a filter setting comes from a place that outranks `.git/config` (a worktree's config, `git -c`, `GIT_CONFIG_COUNT`), and no file was decrypted: remove the override and run `install.sh` again. With "git could not list the tracked files and their attributes", git could not read the index (its own message is above that line), and no file was decrypted that git did not list: fix what git reports and run `install.sh` again.

The last line of the task, `check.sh`, prints one line per part of the setup and fails when one of them is not in place; it changes nothing (see [Checking a clone](#checking-a-clone)). `install.sh` takes no argument but `--help`, and refuses any other with exit status 1 before it changes anything. (Up to v4.0.x it read no argument at all, so a flag of a later release, `install.sh --check` for example, set up the clone without a word.)

## Storage formats: json vs dotenv

`.sops-filter.conf` at your repo root selects how ciphertext is stored in git and, with `SOPS_FILE_MODE`, the permission mode of the decrypted files (see [`examples/sops-filter.conf`](examples/sops-filter.conf) and [Security model](#security-model)):

| | `json` (default) | `dotenv` |
|---|---|---|
| Works for | any text file (keys, PEM, YAML, .env) | `KEY=value` files only |
| Stored as | one SOPS JSON document, whole body encrypted | key names readable, values and comments `ENC[...]` |
| Readable diffs in git hosting UI | no (use local `git diff`) | partially (key names visible) |
| Deploy-time native decryption by file extension (e.g. doco-cd for `.env`) | no | yes |
| Blank lines in the file | fine | **not representable**: use lone `#` lines as separators, or the unchanged-content check breaks and re-encrypts on every add |
| Values that span several lines | fine | **refused** (see below) |
| `.sops.yaml` rules that encrypt only some keys | ignored by `sops` (the whole file is one value) | **refused**: every value must be encrypted |

```
# .sops-filter.conf
SOPS_STORE_FORMAT=dotenv
```

**What the dotenv format refuses.** `sops` reads a dotenv file line by line and stores everything left of the first `=` as a key, in clear. The clean filter therefore checks the file before `sops` sees it and refuses (naming the line number, never the content):

- a line that is neither `# comment` nor `KEY=VALUE` (`#` must be the first character of a comment line);
- a key with characters outside `A-Z a-z 0-9 _ . -` (a leading `export ` is fine);
- a value that opens a quote it does not close on the same line, i.e. a multi-line value. Its continuation lines would become plaintext keys. Use `\n` inside one line, or the json format.

It also refuses the result if any value came back unencrypted: a creation rule with `encrypted_regex`, `unencrypted_regex`, `encrypted_suffix` or `unencrypted_suffix`, or a key ending in `_unencrypted` (the `sops` default suffix).

**`core.autocrlf` needs `-text`, for every storage format.** With `core.autocrlf=true` (common on Windows), git adds CRLF line endings to the ciphertext before the smudge filter sees it; `sops` then fails to decrypt the dotenv ciphertext and the checkout stops. Mark the managed paths `-text` in `.gitattributes`, as the walkthrough and [`examples/gitattributes`](examples/gitattributes) do: `.env filter=sops diff=sops merge=sops -text`. Do this for the json format too, where checkouts still decrypt: without `-text` a fresh clone holds the ciphertext with CRLF line endings until `install.sh` runs, and `git add` may warn that LF will be replaced by CRLF. `install.sh` decrypts such a copy all the same, in both formats: without its CRs it is the stored blob. The plaintext it writes has LF line endings, as the smudge filter's has, and `git status` is clean.

Pick the format before the first encrypted commit. To change it later, on a clone with the files decrypted:

1. Change `SOPS_STORE_FORMAT` in `.sops-filter.conf`.
2. Re-run `install.sh` (it writes the new format into the smudge command; it exits 3 and lists the files still in the old format).
3. Re-encrypt every managed file: `SOPS_FILTER_FORCE_REENCRYPT=1 git add --renormalize .`
4. Commit `.sops-filter.conf` and the files together.

Until step 3 is done, the clean filter and the guard refuse those files and name this command. Other clones must pull and re-run `install.sh`.

## Onboarding a teammate / a new machine

1. Clone the repo. The working tree now holds ciphertext for SOPS-managed files. That is expected: filters live in `.git/config`, which is not cloned.
2. Get decryption access: receive the age private key (or have your cloud identity added to the KMS key policy) and put it where `sops` looks, see [step 1 of the walkthrough](#setup-walkthrough), or point `SOPS_AGE_KEY_FILE` at it. With a key service, sign in first (AWS: `aws sso login`; GCP: `gcloud auth application-default login`; Azure: `az login`; Vault: `vault login`).
3. Run the setup task (or directly `./utilities/sops-git-filters/install.sh`). The install re-smudges the ciphertext files into plaintext in place. On this first run it also writes the list of key services the clone may contact, from the secrets of the default branch, and prints it: check that each line is a key service of yours ([Allowed key services](#allowed-key-services)).
4. Sanity check: `./utilities/sops-git-filters/check.sh` ends with `result: ok`, `cat .env` shows plaintext, `git status` is clean, `git show :.env` shows ciphertext.

If step 3 ends with `STILL ENCRYPTED IN THE WORKING TREE` and exit status 3, `sops` could not decrypt: its own error is printed above that list (no key, expired session). Fix it and re-run `install.sh`. Until then the files stay ciphertext in your working tree. That state is safe while each working copy is the ciphertext the index holds: git treats such a file as unchanged and the clean filter stores it as it is, without a key, so nothing is encrypted twice. A command that moves the index and leaves the working tree alone (`git reset HEAD~1`, `git reset <commit> -- <file>`, `git restore --staged --source=<commit>`, `git read-tree`) ends that: the working copy is then ciphertext that git no longer holds, which the filter must decrypt to check, so without your keys `git status`, `git diff`, `git add` and `git commit -a` fail on it with "… is a SOPS document that does not decrypt with your keys". That is on purpose: stored as it is, such a stale copy could replace whatever the index holds now, a newer secret for example. To get back without the keys, put the version git holds in its place with the `git cat-file blob <id> > <file>` line that error prints, or undo the command that moved the index; with the keys, `git status` works again and shows the file as modified (see [Troubleshooting](#troubleshooting), "… is a SOPS document that does not decrypt with your keys").

**CI / servers that don't need plaintext** (e.g. they only lint or build): do nothing. Without the filters configured, checkouts contain raw ciphertext and nothing decrypts. Deploy tooling that *does* need plaintext should use its own SOPS integration (native SOPS support, `sops exec-env`, or run `install.sh` with a deploy key present).

## Checking a clone

Git runs the copy of the scripts that `install.sh` put under `.git/`, not the checkout of the tool, so an update does nothing in a clone until `install.sh` has run there again. `check.sh` answers whether it has, and whether the rest of the setup is in place. It only reads: it writes no git setting, installed file or hook, and asks `sops` for its version only. Run it from anywhere inside the repository, like `install.sh`:

```sh
./utilities/sops-git-filters/check.sh
```

```
ok    sops        sops 3.13.3 (3.13.0 or newer is needed)
ok    settings    filter, diff and merge driver as install.sh writes them (format: json)
FAIL  copy        installed=4.0.1 checkout=4.1.0: git does not run the scripts of this checkout
                  lib.sh differs from the checkout
                  ...
                  Run install.sh from this checkout, if you trust it: until then git runs the installed copy.
ok    hooks       post-checkout post-merge post-rewrite post-applypatch post-commit run the installed harden-permissions.sh
ok    attributes  no line in info/attributes, core.attributesFile or the system file changes the filter
FAIL  services    no list of key services is set (sops-git-filters.allow)
                  Until there is one, sops is started for no file that names a key service (age and PGP
                  keys need none). Run install.sh: it writes the list from the secrets of the default
                  branch (README, "Allowed key services").
result: fail copy services
```

That is a clone after an update of the tool, before `install.sh` ran again: the installed copy is the older one, and one from before v5.0.0 left no list. Afterwards the last check reads, for a repository with one KMS key:

```
ok    services    sops may contact only the key services these values allow (sops-git-filters.allow)
                  kms arn:aws:kms:eu-central-1:123456789012:key/0f1e2d3c-…  (file:.git/config)
```

- **sops**: on PATH, and 3.13.0 or newer.
- **settings**: the values git uses, from whatever config file, are the ones `install.sh` writes: `filter.sops.required`, `filter.sops.clean`, `filter.sops.smudge` (with the storage format of `.sops-filter.conf`), `diff.sops.textconv` and `merge.sops.driver`; and no `filter.sops.process` is set. A value that differs is named with the place git took it from; one from another file than `.git/config` (`git -c`, a worktree's config, an include) is yours to remove.
- **copy**: the scripts in `.git/sops-git-filters/` are those of the checkout `check.sh` sits in, byte for byte, and no other user can change them (no write bit for the group or others; not on Windows, which keeps no modes). A checkout of the same version with other content (`main`, an edited vendored copy) does not count as installed; the line the installed copy prints compares versions only. When the checkout is older than the installed copy (a branch from before an update), it says so: `install.sh` there would install the older scripts. When the scripts are the same but `INSTALLED` records another checkout (a second clone of the tool), that is a warning: the installed copy watches that one for updates.
- **hooks**: the five permission hooks run the installed `harden-permissions.sh`: each is the hook `install.sh` writes, byte for byte, or holds the line `install.sh` prints for the hooks of other tools. A hook that is missing, not executable or an older one of this tool fails. What `install.sh` leaves alone is a warning: a hook of another tool (or a symlink) without that line, and a hooks directory that other repositories use too, where `install.sh` writes nothing and removes the hooks it wrote (see [File modes](#file-modes)). With `SOPS_FILTER_INSTALL_HOOKS=0` the hooks are not checked.
- **attributes**: no line in `$GIT_DIR/info/attributes`, `core.attributesFile` or the system attributes file can change the filter attribute of a path: the lines the guard blocks on (see [The pre-commit guard](#the-pre-commit-guard)). `attr.tree` or `GIT_ATTR_SOURCE` is a warning: `git add` then takes the attributes from a tree. An edit of a `.gitattributes` that is not staged is not looked at; `git add` obeys it, and the guard blocks the plaintext it lets through.
- **services**: the list of key services `sops` may contact in this clone is set (see [Allowed key services](#allowed-key-services)). It prints every value git reads for `sops-git-filters.allow`, with the place it comes from: `.git/config`, your own `~/.gitconfig`, the command line. No value at all fails: `install.sh` writes the list on its first run, and until then `sops` is started for no file that names a key service. A list that holds `any` is a warning: the list is off.

It leaves decryption to `preflight.sh`, which also names a tracked secret whose key service is not on the list, the blobs in the index to `encryption-guard.sh` and file modes to `harden-permissions.sh`.

Each line starts with `ok`, `warn`, `FAIL` or `error` (the check could not finish) and the name of the check; the lines under it say what to do. The last line is for a program: `result: ok`, `result: warn <check>...`, `result: fail <check>...` or `result: error <check>...`. Exit status 0: set up right (warnings allowed). 1: at least one check failed. 2: no check failed, but the check could not run or finish (not a repository, an unknown argument, `lib.sh` missing, an attributes file or the `.gitattributes` of the index that cannot be read, an unexpected error).

## The pre-commit guard

`encryption-guard.sh` is the independent second line of defense, for the cases where the filter is missing, misconfigured or bypassed.

- Looks at **every** file in the index whose git attribute is `filter=sops` (via `git check-attr`, so nested `.gitattributes` work), not only at the files staged for this commit. A secret that was committed in plaintext earlier blocks every commit until it is fixed. The attributes come from the `.gitattributes` files in the index, the ones the commit carries: an edit of `.gitattributes` that is not staged (say `.env -filter`, which also keeps `git add` from running the filter) does not take a path out of the check. Git also reads attribute files that no commit carries, and `$GIT_DIR/info/attributes` outranks every `.gitattributes`: a line there such as `.env -filter` keeps `git add` from running the filter while the commit still marks the path. The guard blocks while that file sets `filter` to anything but `sops`, or sets or redefines a macro, and while it, `core.attributesFile` or the system attributes file defines a macro that does (`[attr]binary -filter` reaches every path marked `filter=sops binary`). It names the file and the line; remove the line, and put what a path needs into `.gitattributes`. `install.sh` (exit status 3), `preflight.sh` (a warning) and `check.sh` name the same lines. A CI checkout has none of these files, so the guard run there is not affected.
- Reads each blob by object id and checks its structure, to the last byte. In the json format it must be `{"data": "<one ENC[...] value>", "sops": {...}}` and nothing else: no third key, and inside `sops` only the fields `sops` writes, with an encrypted `mac` and a `version`. In the dotenv format every value and every comment must be `ENC[...]`, and the `sops_` metadata must be there. Only the `sops_` lines that `sops` writes count as metadata; any other line that starts with `sops_` must be encrypted like a value. Each `ENC[...]` value must have the shape `sops` writes, from its first character to its last: `data`, `iv`, `tag` and `type` in that order, `data` in base64, an `iv` of 32 bytes and a `tag` of 16 (44 and 24 characters), a `type` that `sops` can decrypt, and nothing after the closing bracket. That narrows what a hand-made document can carry, but only `sops decrypt` can prove that a value is ciphertext: a short password made of base64 characters is valid base64. A blob with a NUL byte is refused in either format: `sops` never writes one, and the `awk` of macOS would not look past it on its line. A search for the string `ENC[AES256_GCM` is not enough: a plaintext file can mention it, and a SOPS envelope can carry plaintext while its MAC is `ENC[...]`. The values of the metadata fields are not checked; some are free text by design (a KMS encryption context, an `encrypted_regex`).
- Skips symlinks and submodules (git never filters them).
- Prints a file name with a control character (a newline, an ESC) as git prints it: in double quotes, with C-style escapes (`"new\nline.env"`). Such a name cannot add a line to the report, and its control characters do not reach the terminal. The filters, the merge driver, `install.sh`, `rekey.sh` and `preflight.sh` print names the same way. A name without control characters is printed as it is, even with a quote or a backslash in it.
- Skips a file added with `git add -N` (intent to add) while its index entry is still empty: a plain `git commit` leaves such an entry out, and `git commit -a` or `git commit -- <file>` stage the content through the filter before the guard runs. Only an empty entry that is missing from the tree git builds for the commit counts; when the guard cannot tell, it checks the entry and blocks.
- Blocks the commit if `.sops.yaml` is missing while SOPS-managed files are tracked.
- Takes time per SOPS-managed file, not per tracked file: git lists the index and its attributes, and only the managed entries are checked one by one. With 60,000 tracked files and 11 secrets a run takes about 0.4 s.
- Fails closed: if it cannot list the index, read the attributes or read a blob, the commit is blocked.

Git runs no pre-commit hook for a merge that needs no manual step: it runs the pre-merge-commit hook (git 2.24 or later). Install the guard as both hooks, as shown below. A merge that brings a plaintext secret then stops before its commit, and `git merge --abort` undoes it. The guard does not stop a commit made with `--no-verify`, which skips both hooks, nor what a fast-forward brings, nor a rebase, a cherry-pick, a revert or a `git am` that needs no manual step: these run neither hook. Run the same script in CI to cover those: see [The guard in CI](#the-guard-in-ci).

To fix a file it reports: run `install.sh`, then `git add --renormalize -- <file>`, and rotate the secret if it was ever pushed.

With the [pre-commit framework](https://pre-commit.com), using the submodule path:

```yaml
- repo: local
  hooks:
    - id: sops-encryption-guard
      name: Verify SOPS-managed files are encrypted
      language: script
      entry: utilities/sops-git-filters/encryption-guard.sh
      pass_filenames: false
      always_run: true
      stages: [pre-commit, pre-merge-commit]
```

The framework installs the pre-commit hook only, unless told otherwise: run `pre-commit install -t pre-commit -t pre-merge-commit`, or put `default_install_hook_types: [pre-commit, pre-merge-commit]` at the top of `.pre-commit-config.yaml`. The other hooks of your configuration that name no `stages` then run before a merge commit too, since the framework runs such a hook at every stage, and a formatter there can stop a merge. To keep them at commit time, add `default_stages: [pre-commit]`; the guard names its own stages.

Or as plain git hooks:

```sh
ln -s ../../utilities/sops-git-filters/encryption-guard.sh .git/hooks/pre-commit
ln -s ../../utilities/sops-git-filters/encryption-guard.sh .git/hooks/pre-merge-commit
```

On Windows, `ln -s` in Git Bash copies the file unless symbolic links are turned on, and the copy does not find `lib.sh`, so every commit stops. Write hooks that run the guard instead (git runs them from the top of the working tree):

```sh
for hook in pre-commit pre-merge-commit; do
  printf '#!/bin/sh\nexec utilities/sops-git-filters/encryption-guard.sh\n' >".git/hooks/${hook}"
  chmod +x ".git/hooks/${hook}"
done
```

## The guard in CI

A hook runs only in a clone where someone installed it, `--no-verify` skips it, and a fast-forward, a rebase or a cherry-pick that needs no manual step runs none. Run the guard in CI as well. It checks the index of a checkout, which holds the commit that was checked out (for a pull request, GitHub's merge of it into the base branch). It needs bash, git and awk: no keys and no `sops`.

On GitHub Actions, this repository is an action (`action.yml`, from v4.1.0 on). It runs `encryption-guard.sh` of the version you pin on the repository you checked out, with no submodule:

```yaml
# .github/workflows/secrets.yml
name: secrets
on: [push, pull_request]
permissions:
  contents: read
jobs:
  encryption-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: realsby/sops-git-filters@v4.1.0
```

Pin a release tag, as above, or the commit of one (`realsby/sops-git-filters@<commit>`, with the tag in a comment). A `v*` tag of this repository cannot be moved or deleted (see [Repository policy](#repository-policy)); a commit is the pin that does not depend on that. Do not use `@main`, where the work between two releases happens.

The step fails when the guard would block a commit, and when it cannot finish its check; the job log shows its report. The action has one input:

- `working-directory`: a directory of the repository to check, relative to the workspace or absolute. The default is the workspace, where `actions/checkout` puts the repository when it has no `path`.

Its name, its input and what a failed step means stay the same within a major version.

On any other CI, clone a release tag of this repository and run the script from the top of your checkout:

```sh
git clone --quiet --depth 1 --branch v4.1.0 https://github.com/realsby/sops-git-filters.git "${TMPDIR:-/tmp}/sops-git-filters"
"${TMPDIR:-/tmp}/sops-git-filters/encryption-guard.sh"
```

With installation option A or B the scripts are in your repository already: run `utilities/sops-git-filters/encryption-guard.sh` (with option A, from a checkout with submodules).

The guard sees the files of one commit, not every commit of a push or a pull request: a plaintext secret that a later commit removed again is still in history, and the guard does not report it. It checks every SOPS-managed file of that commit, not only the changed ones, so add a `schedule:` trigger if commits can reach the default branch without the workflow (`[skip ci]` in a commit message skips it): the next run finds what they brought.

Next to the guard, `rekey.sh --check` tells whether every stored file names the keys of `.sops.yaml` (see [Changing recipients](#changing-recipients-re-key)). It needs `sops` on the runner, and no key; the action does not run it. From the clone of the release tag above, in the checkout of your repository: `"${TMPDIR:-/tmp}/sops-git-filters/rekey.sh" --check`.

## Merging secrets

Git merges what it stores, and for a SOPS-managed file that is ciphertext. Every edit re-encrypts the whole file, so when two branches both changed a secret the two blobs differ on every line. Git then writes conflict markers *into the ciphertext*, the smudge filter cannot decrypt that, and the merge dies half-way: no `MERGE_HEAD`, nothing to abort, the working copy of the file deleted. `git rebase`, `git cherry-pick`, `git stash pop` and `git stash --keep-index` followed by `pop` fail the same way.

`merge-driver.sh` merges the **plaintext** instead. It decrypts the three versions (common ancestor, ours, theirs), runs `git merge-file` on them and encrypts the result with the clean filter. Turn it on per path:

```
.env   filter=sops diff=sops merge=sops -text
```

`install.sh` registers the driver (`merge.sops.driver`), so existing clones must run it once more. It needs git 2.34 (`git stash pop`: 2.37); with an older git the merge stops, see [Requirements](#requirements).

- **Changes to different lines** merge by themselves.
- **A real conflict, json format:** the working copy gets the usual `<<<<<<<` `=======` `>>>>>>>` markers, in plaintext. Edit the file, `git add` it, continue. Git never sees the marked-up plaintext: what it stores during the conflict is encrypted like everything else.
- **A real conflict, dotenv format:** marker lines are not `KEY=VALUE` and cannot be stored. Our version is kept and the conflict is reported. Take a side with `git checkout --theirs -- <file>` (or `--ours`), or use `git mergetool` (mind the plaintext files it writes, below); then `git add`.
- **No keys, no merge:** the driver has to decrypt. Without a key or cloud session git reports `failed to execute internal merge` and changes nothing; sign in and run the merge again.
- **Plaintext on disk:** for the length of the merge the three decrypted versions sit in a private directory (mode 0700) under `.git/`, removed on exit. `git merge-file` needs real files. If a run is killed (`kill -9`, a power loss, an IDE that kills its git), the directory stays until the next merge, the next checkout of a secret or `install.sh` in that worktree removes it, once the process that made it is gone; `install.sh` names what it removed. The files of a merge that is still running are left alone for up to a day, and so are those of a run that cannot be asked from here (one in a container or on another host that shares the working tree).
- **`git mergetool` writes plaintext next to the secret.** While the merge tool runs, the three versions and a copy of the working file sit in plaintext in the directory of the secret: `_LOCAL_1234.env`, `_REMOTE_1234.env`, `_BASE_1234.env` and `_BACKUP_1234.env` for `.env`, `.env_LOCAL_1234.production` and the like for `.env.production` (1234 is a process id). Git removes them when the tool exits normally; they stay when it is killed. Afterwards `<file>.orig` is left behind: the working copy from before the tool ran, in plaintext (with the conflict markers in the json format), and with the mode of that working copy: in the json format `0644` with the usual umask (git wrote the file during the merge, and no hook runs after a merge that stops on a conflict), in the dotenv format the `0600` it had (the driver left the file alone). A name like `prod.env.orig` or `.env_LOCAL_1234.production` matches none of the walkthrough's patterns, so `git add -A` would commit it unencrypted and the guard would not see it. Before you start it, set `git config mergetool.keepBackup false` (no backup) and `git config mergetool.writeToTemp true` (the temporary files go to a private directory outside the working tree), and keep the `.gitignore` lines of [step 3](#setup-walkthrough).

Without `merge=sops`, the minimum is `merge=binary` on the same paths: git then reports an ordinary conflict and keeps your version, instead of dying.

## Changing recipients (re-key)

After you add or remove a key in `.sops.yaml`, the files already in git are still encrypted for the old recipients. Editing nothing and re-adding them does not help: the clean filter reuses the stored blob whenever the plaintext is unchanged. Re-key the stored blobs instead:

```sh
./utilities/sops-git-filters/rekey.sh --check   # which files name other keys than .sops.yaml (needs no key)
./utilities/sops-git-filters/rekey.sh           # re-key them and stage the result
git commit
```

`rekey.sh` copies each SOPS-managed blob from the index into a private directory under `.git/` (ciphertext only), runs `sops updatekeys` on it against your `.sops.yaml`, and stages the result with `git update-index`. If it is killed, that directory is removed as a merge's is (see [Merging secrets](#merging-secrets)). For each file it prints the keys added and removed, for example `re-keyed  .env` and below it `added:   age1…`. The working tree is not touched. It needs decryption access, and it accepts paths to limit the run. `--dry-run` does the same and stages nothing.

**`--check` needs no key.** It runs `sops updatekeys` without `--yes` and with no input: `sops` compares the keys each blob names with those of the creation rule that matches its path, prints the difference and stops at its question, before it asks for the data key. Nothing is staged, and no key service is contacted, so `--check` does not ask the list of [allowed key services](#allowed-key-services) either: it works in a CI job, which has none. `rekey.sh --check` exits 0 when every file names exactly the keys of `.sops.yaml`, and 1 when a file names other keys or cannot be checked; it names the files and the keys. The guard cannot see this: it checks that a blob is encrypted, not for whom. A blob made by hand can name one key more than `.sops.yaml`, and everyone still decrypts it as before. A file nobody edited keeps a recipient that left `.sops.yaml` until someone re-keys it. Run the check in CI next to the guard; it needs `sops` on the runner, and no key:

```sh
./utilities/sops-git-filters/rekey.sh --check
```

The check compares the names of the keys, as `sops` reads them from the metadata. It cannot prove who can decrypt; that needs the keys. A blob made by hand can still give its data key to a key it does not name where `sops` reads, for example in an entry that carries the name of another key. `sops` does not compare `shamir_threshold` either: a value in `.sops.yaml` that differs from the stored one is not reported, and a re-key keeps the stored one.

**Review every change to `.sops.yaml`.** It decides who can read every secret edited after it, whether or not anyone runs `rekey.sh`: the next edit of a file re-encrypts it for the keys `.sops.yaml` names then. A one-line change that adds a recipient is easy to wave through. The clean filter prints a line when a re-encryption changes the keys of a file, for example `sops clean filter: the keys of .env change with this version (from .sops.yaml): added: age age1…`, but by then the change is merged. Put `.sops.yaml` under CODEOWNERS or a required review.

**Adding a key service** (a KMS key, a Vault) is a change every clone must allow: add it to the list of your clone before you run `rekey.sh`, and give your team the line to run before they pull. `rekey.sh` and `rekey.sh --dry-run` ask a key service for the data key, so they stop at a stored file that names one outside the list. See [Allowed key services](#allowed-key-services).

**Removing a recipient is not revocation.** `sops updatekeys` keeps the data key, and history keeps the old blobs: whoever was removed could read everything up to now. Rotate the secret values. Editing a value re-encrypts that file with a fresh data key; to do that for files you did not edit, run `SOPS_FILTER_FORCE_REENCRYPT=1 git add --renormalize .`

## When sops cannot decrypt: preflight and recovery

Git removes a SOPS-managed file from the working tree *before* it runs the smudge filter. If `sops` cannot decrypt at that moment (a session with the key service that expired, a key that is not on this machine), or the file names a key service that the clone does not allow ([Allowed key services](#allowed-key-services)), the command stops right there. That is on purpose: the filter fails closed and never writes ciphertext or an empty file where a secret belongs. But the command is left half-done.

**Ask first.** `preflight.sh` decrypts stored blobs to `/dev/null`, one for every set of keys that your tracked secrets name (with one `.sops.yaml` rule for all files that is a single decryption; a set is the whole access rule: key groups, the keys in each, the threshold), and names what to check when that fails:

```sh
./utilities/sops-git-filters/preflight.sh && git pull
```

Exit status 0: decryption works. 1: it does not, or a file names a key service the clone does not allow (`sops` is not started for that file), so do not pull, check out, merge or rebase now. 2: the check could not run or is incomplete (not a repository, `sops` missing, the index or a stored blob unreadable). It writes nothing and prints no plaintext; `--quiet` prints nothing when decryption works, except the warning (on stderr) that some SOPS-managed files are not encrypted SOPS documents and were not checked. It checks the versions in the index, those of the current checkout, and no other commit: not the commits a `git pull` would fetch, and not a local branch, tag or stash you switch to, merge or rebase onto. A file there may be encrypted for other keys (a `.sops.yaml` rule that changed in between, a file under a rule only the deploy key opens), and git then stops half-way all the same. A script or an assistant that runs git for you should call it before any command that changes the working tree.

**What a stopped command leaves behind** (measured with git 2.54):

- `git pull`, `git merge`, `git checkout <branch>`, `git switch`: exit status 128 at the first secret that changed, with `fatal: <file>: smudge filter sops failed` under the `sops` error and the lines of the smudge filter (what to check for the keys of that file). `HEAD` has not moved. In `git status --short` that secret shows as ` D` (git removed it), the files git wrote before it show as ` M` (they hold the *new* version) or `??` (files the new commits add), and everything later in sort order is as it was.
- `git rebase`: the same, with the rebase left in progress.
- `git checkout -- <secret>` and `git restore <secret>`: the working copy of that secret is gone (` D`).
- `git log -p`, `git show` and `git diff` over a commit that touches a secret: exit status 128, nothing changed.

**Do not run `git commit -a`, `git add -A` or `git stash` in that state.** They would record the deletion of the secret.

**The way back:**

1. Make the keys or the session available again, or allow the key service with the `git config` line the message printed (if it is one of yours), and check with `./utilities/sops-git-filters/preflight.sh`.
2. A rebase: `git rebase --abort` puts the branch and the files back. Then start it again.
3. Anything else: put the working tree back to what `HEAD` says, then repeat the command.

   ```sh
   git status --short
   git checkout -- <each " D" secret, and each " M" file you did not edit yourself>
   rm <each "??" file that the stopped command created>
   ```

   Not sure which files those are? Repeat the command: git stops again before it changes anything and names the files in its way ("Your local changes to the following files would be overwritten", "The following untracked working tree files would be overwritten"). Your own uncommitted edits to other files stay as they are through all of this.

## Allowed key services

A SOPS document says in clear which key holds its data key: an age recipient, a KMS key, a Vault address. `sops` asks the service it finds there, with your credentials. Git runs the smudge filter on every blob it writes or shows, and a blob of a branch you only fetched is enough: `git diff main origin/their-branch`, `git log -p`, `git show`, a checkout, a merge. So a file in someone else's branch could make `sops` send your Vault token to their server (the one in `VAULT_TOKEN`, or the one `vault login` wrote to `~/.vault-token`), or call AWS for a key in their account: the owner of a key can see who used it, and from which address.

Since v5.0.0 every clone has a list of the key services `sops` may contact. Each script reads the key services a stored file names **before** it starts `sops`, and stops when one of them is not on the list. `sops` is not started, so nothing is sent. `age` and PGP keys are used on your machine and always pass.

```
sops smudge filter: ci.env names a key service that this clone does not allow:
      hc_vault https://vault.mallory.example
  sops was not started: nothing was sent to a key service.
  If that is a key service of this repository, allow it in this clone and repeat the command:
      git config --local --add sops-git-filters.allow 'hc_vault https://vault.mallory.example'
  If you did not expect it, do not: the file may come from someone who wants your
  credentials sent there. README, "Allowed key services".
```

**The list** is the git setting `sops-git-filters.allow`, with one value per key service. `install.sh` writes it into `.git/config` of the clone. It is never read from a tracked file: a branch could add its own server there. A value in your own `~/.gitconfig` counts too, for every clone; with a list there, `install.sh` writes none into a clone, and you keep the list yourself.

| Value | What it allows |
| --- | --- |
| `kms <ARN>` | that AWS KMS key, used with your own credentials |
| `kms <ARN> <role ARN>` | that key through that role: `sops` first asks AWS to assume the role the file names |
| `gcp_kms <resource id>` | that GCP KMS key |
| `hckms <key id>` | that Huawei Cloud KMS key (`region:uuid`) |
| `hc_vault <address>` | every key of the HashiCorp Vault (or OpenBao) at that address |
| `azure_kv <vault URL>` | every key of that Azure Key Vault |
| `none` | nothing. It says that the list is set: the value of a repository with age or PGP keys only |
| `any` | every key service: `sops` is started on any blob, as before v5.0.0 |

How a value is compared with what a file holds:

- **Character for character.** Nothing is normalised: `https://vault.example.com` and `https://vault.example.com:443` are two addresses, and so are `https://…` and `HTTPS://…`. Copy the line the message prints.
- **An ARN, a role, a resource id or a key id may end in `*`**, which stands for any rest. `kms arn:aws:kms:eu-central-1:123456789012:*` allows every key and alias of that account in that region, and `gcp_kms projects/my-project/*` every key of that project. Anywhere else `*` is an ordinary character.
- **An address is always compared whole**, with no `*`: what starts like `https://vault.example.com` can be `https://vault.example.com.mallory.example`.
- **A KMS entry with a role needs a value that names the role**, and such a value allows no entry without a role. The role comes from the file too, and assuming it is a call that the owner of the role sees.
- **What cannot be compared is refused.** A name with a character outside `A-Z a-z 0-9 . _ : / @ + = , [ ] -` (`sops` may read an escape in it as another character than the check does). A KMS ARN or role that is not in the form AWS gives them, `arn:aws:kms:<region>:<account>:key/<id>` (or `alias/<name>`) and `arn:aws:iam::<account>:role/<name>`: `sops` finds the region of a looser name in another place than its fields say. A file with a control character, which `sops` never writes. And in the json format a blob that is not a complete SOPS document (its keys cannot be read; the message says what the check found). Only `any` lets such a file reach `sops`.

The `aws_profile` and the encryption `context` of a KMS entry are not on the list: the profile picks one of your own profiles, and the call still goes to AWS for a key you allowed.

**`install.sh` writes the list once**, on its first run in a clone, which is also the first run after an update from v4: the key services that the secrets of the default branch name, each by its full name, or `none`. It prints them, and the commit it read:

```
Key services: this clone allows these from now on (sops-git-filters.allow in .git/config).
  Read from the default branch (origin/main, commit 1a2b3c4d5e6f).
  Check that each of them is yours:
    kms arn:aws:kms:eu-central-1:123456789012:key/0f1e2d3c-…
  sops is not started on a file that names another key service. README, "Allowed key services".
```

The default branch is the commit that `refs/remotes/origin/HEAD` points to: the branch the remote `origin` serves by default, as of your last clone or fetch (`git clone` sets that ref; `git remote set-head origin -a` sets it again). It is what your project has merged, whatever you have checked out. The files of the branch you are on do not get to write the list: they are what the list is there to judge, and you may run `install.sh` right after you checked out someone's branch. Nor does the index, which holds the other side while a merge is in progress. The secrets of that commit are the files its own `.gitattributes` marks `filter=sops`. A clone without that ref (no remote named `origin`, a repository made with `git init`, the checkout of a CI job) has nothing better than the commit that is checked out, and `install.sh` says that it read that one. When it cannot read a secret of that commit (a partial clone without a connection), it stops before it writes anything: a key service left out of the first list would stay left out.

So a repository that works on its default branch works after the update, and is protected from then on. A file of the branch you are on that names another key service is refused like any other: the run lists it, with the line that would allow it, and exits 3. Later runs keep the list and add nothing: they would otherwise allow what a branch you checked out names. They list the tracked files that name anything else, with the lines that would allow it, and exit 3.

```sh
# what this clone allows
git config --local --get-all sops-git-filters.allow
# one more key, or every key of an account in a region
git config --local --add sops-git-filters.allow 'kms arn:aws:kms:eu-central-1:123456789012:*'
# start over: the list is read from the default branch again
git config --local --unset-all sops-git-filters.allow && ./utilities/sops-git-filters/install.sh
```

Read what the first run prints. In a clone without `refs/remotes/origin/HEAD` it trusts the commit that is checked out: the checkout of a CI job is such a clone, and on a pull request what is checked out is the pull request. Give such a job no credentials for a key service, or set the list in the job before `install.sh` runs (`git config --local sops-git-filters.allow none`, or the values you use).

**Older versions of a secret can name a key service that the newest does not**: a KMS key you retired, a Vault you moved away from. The first list holds what the default branch names now, so `git log -p`, a diff against an old commit, a checkout of an old tag or `git bisect` stops at such a version until you allow that key service too. The message prints the line. `git diff --no-textconv` and `git log` without `-p` need no `sops`.

**When your team adds a key service** (a KMS key next to the age keys, another Vault), every clone has to allow it, by hand. Until it does, git stops at the first file that names it, as it does when `sops` cannot decrypt: [When sops cannot decrypt](#when-sops-cannot-decrypt-preflight-and-recovery) says what that leaves behind and how to get back. So:

1. Whoever adds it allows it in their own clone first, then changes `.sops.yaml` and runs `rekey.sh`. Without the first step `git add` and `rekey.sh` refuse what `sops` returns and print the line to run.
2. Put that line into the pull request. Everyone runs it before they pull: `git config --local --add sops-git-filters.allow '…'`. A server or a CI runner that keeps its clone between runs needs it too; a job that clones afresh and runs `install.sh` does not.
3. Pulled first? Run the line the message printed, then follow "The way back" of that section.

**The way out.** `git config --local --add sops-git-filters.allow any` (with `--global` in place of `--local`: for all your clones) switches the check off: `sops` is started on every blob, as in v4. To switch it on again: `git config --local --unset sops-git-filters.allow '^any$'`. For one command: `git -c sops-git-filters.allow=any <command>`.

**What the list cannot check beforehand.** It covers what a stored file names. The keys `sops` encrypts *for* come from `.sops.yaml` in your working tree, and the scripts cannot read that file the way `sops` does. After you checked out a branch, an edit of a secret there (`git add`, and a `git status` or `git diff` that looks at the file) is encrypted for the keys that branch's `.sops.yaml` names, and `sops` contacts them. Two things limit that:

- `sops` keeps to the Vault addresses of the list by itself: the scripts hand them over in `SOPS_HC_VAULT_ALLOWLIST` (`none` when the list has no Vault), so a Vault that only `.sops.yaml` names gets no token. That is why 3.13.0 is the oldest `sops` this tool accepts: 3.12 does not know the variable. (`sops` also takes a path below an address of the list, `https://vault.example.com/team-a` for `https://vault.example.com`: the same server.)
- What `sops` returns is compared with the list before git gets it. A result that names a key service outside the list is not staged, and the message prints the line that would allow it. By then `sops` has asked that service to encrypt: a cloud KMS (AWS, GCP, Azure, Huawei Cloud) has seen a call from you.

So read the `.sops.yaml` of a branch before you edit a secret on it, and keep that file under a required review.

## Downgrading and removing

**Going back to an older version.** Do what an update does, with the older tag: check it out in the submodule (or copy its scripts) and run its `install.sh` in every clone. It replaces the copy under the git directory and the settings, and the hooks have had the same text since v3.0.0. The secrets in git need nothing: going back from v4.0.1 to v4.0.0, v3.2.0 and v3.0.0 was tried, and each read and wrote them. Read the release notes in between first: an older version lacks the fixes of the newer ones (see their "Security" sections), and it may need another `sops`. A release before v5.0.0 does not know the list of [allowed key services](#allowed-key-services): the setting stays in `.git/config`, unused, and `sops` is started on any blob again (going back from v5.0.0 to v4.1.0 was tried). Before v3.0.0, git ran the scripts of the working tree (see [Security model](#security-model)).

**Removing it from a clone.** `install.sh` changes the clone and nothing else:

- the copy that git runs: the directory `sops-git-filters` in the common git directory (`.git/` in a plain clone; `git rev-parse --git-common-dir` names it), with `lib.sh`, `clean-filter.sh`, `smudge-filter.sh`, `merge-driver.sh`, `harden-permissions.sh`, `INSTALLED` and the clean filter's `cache/`;
- `.git/config`: the sections `filter.sops`, `diff.sops` and `merge.sops`, the list `sops-git-filters.allow` if it wrote one (it printed "Key services: this clone allows …" then), and `core.trustctime=false` if you had not set `core.trustctime` yourself (it printed "Set core.trustctime=false" then);
- five hooks, `post-checkout`, `post-merge`, `post-rewrite`, `post-applypatch` and `post-commit`, in `.git/hooks` or in the directory that `core.hooksPath` names when it is the repository's own. Each holds the line `# managed by sops-git-filters (secret file permissions)`.

Undo them from the top directory of the clone:

```sh
git config --local --remove-section filter.sops
git config --local --remove-section diff.sops
git config --local --remove-section merge.sops
git config --local --unset-all sops-git-filters.allow   # the list of key services, since v5.0.0
git config --local --unset core.trustctime        # only if install.sh set it
(cd "$(git rev-parse --git-path hooks)" && grep -l -x -F '# managed by sops-git-filters (secret file permissions)' post-checkout post-merge post-rewrite post-applypatch post-commit)
```

Delete the hooks that the last line lists (one you added lines to by hand: take out what `install.sh` wrote), and the directory `sops-git-filters` in the common git directory. A merge or a re-key that was killed can have left a `sops-merge.*` or `sops-rekey.*` directory, with decrypted content, in the git directory of the worktree it ran in (`git rev-parse --absolute-git-dir` in that worktree; `.git/` in a plain clone, `.git/worktrees/<name>/` for a linked worktree): delete those too. Then `git config --local --get-regexp '^(filter|diff|merge)\.sops\.|^sops-git-filters\.'` prints nothing. What you set up yourself is still there: the guard as a pre-commit hook (`.git/hooks/pre-commit` or `.pre-commit-config.yaml`), the lines in `.gitattributes`, `.sops.yaml`, `.sops-filter.conf` and the submodule.

Keep the filters in a clone of a repository that still marks files `filter=sops`. Without them git stores what the working tree holds: an edited secret goes into the index in clear, and only the guard stops the commit.

**Leaving it for good.** First decide what the secrets in git become, and change `.gitattributes` in one commit. Remove the setup of each clone after that commit, as above.

- Keep them encrypted, as SOPS files you read with `sops`: take the `filter=sops` lines out of `.gitattributes` and commit it. Then delete the plaintext copy of each secret and check it out again, `rm -- <file> && git checkout -- <file>`: without the attribute git writes what it holds, the ciphertext. A `git checkout` alone leaves the plaintext copy in place, because git trusts the file's saved timestamps and finds nothing to do. `sops decrypt --input-type json --output-type binary <file>` reads it (the json storage format), or `sops decrypt --input-type dotenv --output-type dotenv <file>` (dotenv). Everyone else must do the same right after they pull that commit: until then they keep a plaintext copy that `git status` may not even list, their first edit of it goes into a commit in clear, and the guard no longer looks at that path.
- Store them in clear: take the lines out and stage the files with `git add --renormalize <file>`. A plain `git add` can keep the ciphertext, for the same reason: git does not read the file again. That commit holds the secrets in clear, for everyone who can read the repository.

The history keeps the ciphertext either way, and reading it still needs the keys.

## Security model

What you get:

- **Fail-closed staging.** The clean filter exits non-zero when it can't encrypt (`sops` missing, `.sops.yaml` missing, encryption error) and `filter.sops.required=true` turns that into an aborted `git add`: a failure shows up as an error, never as a plaintext commit. `install.sh` writes that flag on every run, first, and stops if a `filter.sops.process` setting would override the filter.
- **`.sops.yaml` alone decides the recipients.** `sops` lets `SOPS_AGE_RECIPIENTS`, `SOPS_KMS_ARN`, `SOPS_GCP_KMS_IDS`, `SOPS_AZURE_KEYVAULT_URLS`, `SOPS_VAULT_URIS`, `SOPS_PGP_FP` and `SOPS_HUAWEICLOUD_KMS_IDS` replace the keys of a creation rule, and `SOPS_CONFIG` replaces `.sops.yaml` itself. The clean filter drops them (with a one-line note) and names the `.sops.yaml` at the top of the working tree with `--config`, so a variable left over in your shell cannot encrypt a secret for the wrong keys, and a `.sops.yaml` in a subdirectory decides nothing.
- **No blind re-encryption.** If the stored version of a secret cannot be decrypted, the clean filter stops with the `sops` error. A comparison that worked is remembered for 10 minutes: in that time a run asked the same question does not decrypt again, so keys that became unavailable (an expired session, a revoked grant) are noticed at the first run after that, or at once with `SOPS_FILTER_CACHE=0`. What is remembered holds no plaintext: see [What the clean filter remembers](#what-the-clean-filter-remembers). Input that already is ciphertext is stored unchanged only when it is the version git holds. Any other SOPS document must decrypt with your keys first: one encrypted for another project's keys, or a forged one, is refused instead of being committed for teammates to find at their next checkout.
- **The output is checked, twice.** The clean filter refuses what `sops` returns unless it is a completely encrypted SOPS document. The guard then re-checks every tracked SOPS-managed blob at commit time, with no dependency on the filter machinery.
- **`sops` asks only the key services you allowed.** A stored file names the key service that holds its data key, and git decrypts every blob it shows: one of a branch you only fetched is enough. Each script reads those names first and starts `sops` only when the list of the clone allows every one of them; `install.sh` writes that list on its first run, from the secrets of the default branch. Before v5.0.0 a file in someone else's branch could make `sops` send your Vault token to an address of their choice, or call AWS for a key in their account. See [Allowed key services](#allowed-key-services).
- **Git runs a copy that no checkout can change.** `install.sh` copies the scripts git needs into `sops-git-filters/` inside the git directory (the common one, shared by all worktrees), and git config and the hooks name that copy with a path that is resolved when the command runs. Before v3.0.0 they named the scripts in the working tree: with a vendored copy of the tool, checking out a branch ran that branch's `harden-permissions.sh` through the post-checkout hook, and the next `git status` ran its `clean-filter.sh` with your plaintext on stdin. What still runs from the working tree is what you start yourself: `install.sh`, `rekey.sh`, `preflight.sh`, `check.sh`, and `encryption-guard.sh` through your pre-commit configuration. So run `install.sh` only from a checkout you trust (your main branch, a release tag): it is the step that decides which code git runs from then on.
- **No plaintext in the remote, the object store or the stash.** They hold ciphertext only. Plaintext still appears in a few places outside the object store: the temporary files git writes for `textconv` (`$TMPDIR/git-blob-XXXXXX/`, mode 0600 in a 0700 directory; one stays behind after `kill -9`), `.git/COMMIT_EDITMSG` after `git commit -v` (it holds the plaintext diff), the output of `git diff`, `git show` and `git log -p`, and `git archive`, which emits plaintext. To keep secrets out of archives, add `export-ignore` to the managed paths in `.gitattributes`, for example `.env filter=sops diff=sops merge=sops export-ignore`. Multi-recipient keys and break-glass access come from SOPS key groups.
- **Mode 0600 on decrypted files.** Git only round-trips the executable bit, so every smudge (clone, `checkout`, `pull`, the re-smudge pass in `install.sh`) writes the decrypted secret with your *umask*, which is `0644` on a default workstation: a world-readable deploy key, API key, kubeconfig or cluster-secrets bundle (and OpenSSH refuses a `0644` private key). `harden-permissions.sh` chmods every `filter=sops` file to `0600` (a file tracked as executable, mode `100755`, gets `0700`, so git sees no mode change); `install.sh` runs it and installs five hooks that run it again (the installed copy of it): `post-checkout`, `post-merge`, `post-rewrite`, `post-applypatch` and `post-commit`, which covers checkout, switch, pull, merge, rebase, `commit --amend`, `git am`, commit, cherry-pick and revert (what is not covered is under [Limitations](#limitations)). The hooks go into the repository's own hooks directory, nowhere else: when `core.hooksPath` names a directory that other repositories use too (a machine-wide `~/.githooks`, say), `install.sh` writes nothing there, and it prints one line to add to your own hooks instead. A `core.hooksPath` inside the working tree (`.githooks`, say) is the repository's own, so the five hooks land in the working tree: `git status` lists them as untracked and `git add -A` commits them. That is harmless, as the hook text is the same in every repository and runs only the installed copy, where there is one; commit them or add them to `.gitignore`, as you prefer. That line runs the installed copy of the repository the hook runs in, and does nothing where `install.sh` never ran. Hooks that `install.sh` wrote into such a directory up to v2.0.0 are removed on the next run. Override the mode with `SOPS_FILE_MODE` in `.sops-filter.conf` (owner and group bits only, such as `640`, which gives `740` to an executable file; a setuid, setgid or sticky digit or any bit for others is refused: the files then get `0600` and the script exits with an error), or skip the hook install with `SOPS_FILTER_INSTALL_HOOKS=0`. Because a chmod changes a file's inode change time, `install.sh` also sets `core.trustctime=false` in the repository: git would otherwise take a freshly chmod-ed secret for locally modified. A value you set yourself (`git config core.trustctime true`) is left alone.

What you must still do:

- **Protect working trees.** Checked-out secrets are plaintext on disk; that is what the tool is for. `0600` keeps other local accounts out; full-disk encryption and access control against everything else are on you.
- **Re-run the tightening where hooks don't reach.** The hooks live in `.git/hooks`, which is not cloned, so a clone that never runs `install.sh` gets neither the filters nor the permissions. Anything that materialises secrets outside git (`sops decrypt > file`, a deploy script, an editor's temp copy) sets its own mode: run `harden-permissions.sh` afterwards or set the mode yourself. Do the same after `git stash`, `git stash pop` and `git reset --hard`: git runs no hook for them.
- **Read the `.sops.yaml` of a branch before you edit a secret on it.** The list of allowed key services covers what stored files name. What `sops` encrypts for comes from the `.sops.yaml` of your working tree: after a checkout of someone else's branch, the next `git add` of a secret you edited there (or a `git status` or `git diff` that looks at it) makes `sops` contact the key services that file names. `sops` gives a Vault outside the list no token, and the clean filter refuses the result, but a cloud KMS has seen the call by then. See [Allowed key services](#allowed-key-services).
- **Review changes to `.sops.yaml`.** It decides who can read every secret edited after it. Put it under CODEOWNERS or a required review, and run `rekey.sh --check` in CI: it fails while the keys a stored file names, where `sops` reads them, differ from those of `.sops.yaml`. See [Changing recipients](#changing-recipients-re-key).
- **Client-side hooks are opt-in.** A collaborator who never runs `install.sh`/`pre-commit install` has no filter and no guard; if they create a *new* secret file it lands in plaintext. Mitigate with a CI check: run `encryption-guard.sh` on a checkout of the repository, with the action of this repository or from a checkout of a release tag (see [The guard in CI](#the-guard-in-ci)). It needs no keys. It catches a new file only when `.gitattributes` marks its name, which the wildcards are for. A search for `ENC[AES256_GCM` is not enough: a dotenv file with one encrypted value next to plaintext ones passes it, and so does a SOPS envelope that carries plaintext (its MAC is always `ENC[...]`).
- **Scan for copies under other names.** The filters and the guard act only on the paths that `.gitattributes` marks. A copy of a secret under another name (`.env-2026-11-24`, `env.production.txt`, see [step 3 of the walkthrough](#setup-walkthrough)) is committed in clear without a word. A scanner that reads content catches many such copies: [gitleaks](https://github.com/gitleaks/gitleaks) in CI, or the secret scanning and push protection of your git host (GitHub has both). It knows the formats of common tokens and keys, not an arbitrary password, so it backs up the patterns and does not replace them. Run it where the managed files are ciphertext, in CI or on the host: in a clone with the filters, `git diff` and `git log -p` show them in clear, and a scanner that reads that output reports every one.
- **History is forever.** Anything committed in plaintext *before* adoption stays in history: rewrite history or rotate those secrets.
- **Rotate on suspicion.** Ciphertext in a public/leaked repo is only as strong as your key custody.

## Repository policy

`main` carries GitHub branch protection (no force-push, no deletion, enforced for admins), and a release tag (`v*`) cannot be moved or deleted once it is pushed. To report a security problem, see [SECURITY.md](SECURITY.md).

## Limitations

- **Text files only.** File content passes through shell variables, and a shell variable cannot hold a NUL byte. A file with NUL bytes (a keystore, a DER certificate, UTF-16 text) is refused: `git add` fails and says why, instead of storing the file damaged. Store a text form of it (base64, PEM, UTF-8). Fine for `.env`, PEM/OpenSSH keys, YAML, JSON.
- **Trailing-newline normalization.** Content round-trips exactly, except in rare cases such as a file whose last line has no terminating newline *and* SOPS dotenv format (which appends one).
- **Merges need the driver.** Without `merge=sops` (or at least `merge=binary`) on a path, two branches that both changed that secret cannot be merged; see [Merging secrets](#merging-secrets).
- **Files nobody edits keep their recipients until `rekey.sh`.** Touching and re-adding a file does not re-encrypt it; editing it does, for the keys `.sops.yaml` names then. `rekey.sh --check` lists such files. See [Changing recipients](#changing-recipients-re-key).
- **A key service that is new to a clone stops git there until the clone allows it.** When a file names a KMS key or a Vault that is not on the list of the clone, checkout, pull, diff and merge stop at that file, and someone has to run the printed `git config` line in each clone. That is the price of not sending credentials to a service a file chose. See [Allowed key services](#allowed-key-services).
- **One filter name.** Everything is registered under the `sops` filter/diff driver; per-path different formats aren't supported (one `SOPS_STORE_FORMAT` per repo).
- **`git add -p` stages a managed file whole.** Git shows the ciphertext, not your plaintext edit, and cannot stage part of the file. Stage the whole file with `git add`.
- **Mode 0600 does not come back after every command.** Git runs no hook after `git stash`, `git stash pop`, `git reset --hard` and `git sparse-checkout add`. A secret that one of them writes again has your umask mode (usually `0644`) until the next commit, checkout or merge, or until you run `harden-permissions.sh`. A new secret has the umask mode until its first commit.
- **Windows: no file modes, no symbolic links, and `path_regex` sees backslashes.** The scripts run in Git Bash, the bash of Git for Windows, and CI runs the tests there. Where Windows differs:
  - NTFS keeps no Unix file modes. `chmod 600` changes nothing, so `harden-permissions.sh` and the hooks cannot make a secret private there; `install.sh` says so. The clean filter's cache ([What the clean filter remembers](#what-the-clean-filter-remembers)) works there, but the check that its directory and key are closed to others sees only the modes Git Bash makes up: they are as private as the folder, like the decrypted secrets next to them. Who can read a decrypted secret is up to the NTFS permissions of its folder: keep the clone in a folder only you can read. Your user profile (`C:\Users\<you>`) is one; a folder made at `C:\src` is not, every user of the machine can read it.
  - `ln -s` copies the file instead of linking it, unless symbolic links are turned on. The README's symlink for the guard does not work there; use the hook script that [The pre-commit guard](#the-pre-commit-guard) shows.
  - `sops` matches a `path_regex` of `.sops.yaml` against the path with backslashes, `prod\deploy.env`: a rule `^prod/` matches nothing, and the file gets the keys of the next rule that matches, a catch-all one too. Write the separator as `[/\\]`, `^prod[/\\]`, which matches on every system.
  - A file name with `:`, `\`, `*`, `?`, `"`, `<`, `>`, `|` or a control character cannot exist on NTFS, and git for Windows refuses it.
- **A secret with uncommitted changes costs key-service calls, the first time git looks at it.** Git runs the clean filter again whenever it compares the file: twice for one `git diff`, up to once for one `git status` (measured with git 2.54). The first run after an edit decrypts the stored version and encrypts the new one; later runs give the same answer for 10 minutes without `sops` ([What the clean filter remembers](#what-the-clean-filter-remembers)). `git diff` still decrypts the stored version for the text it shows, and so does any command that shows a SOPS-managed file in clear.
- **A commit can take its own secret out of the guard's view.** The guard checks the paths that the `.gitattributes` of the commit marks `filter=sops` (and blocks while a local attribute file could override them, see [The pre-commit guard](#the-pre-commit-guard)). A commit that stages `.env -filter` in `.gitattributes` together with a plaintext `.env` passes it: in that commit the path is not SOPS-managed, and git did what the attributes say. Review changes to `.gitattributes` as you review changes to `.sops.yaml` (CODEOWNERS, a required review).

## Troubleshooting

**`git add` fails with "filter 'sops' failed" / ERROR: .sops.yaml missing**
This is intended: encryption is not possible, so staging is refused. Create `.sops.yaml` (or fix `sops` on PATH) and retry.

**`install.sh` stops with "filter.sops.process is set outside this repository's .git/config"**
Another tool registered a long-running filter under the same driver name (`sops`), in your global or system git config. Git prefers it over the clean/smudge commands, so `clean-filter.sh` would never run. Remove that setting (`git config --global --unset filter.sops.process`) and re-run `install.sh`. A copy in the repository's own `.git/config` is removed for you.

**Fresh clone: `.env` is full of `ENC[...]` gibberish**
Filters aren't configured yet on this clone. Run `install.sh`: it configures `.git/config` and decrypts pre-setup checkouts in place. Still ciphertext afterwards? `install.sh` then ended with `STILL ENCRYPTED IN THE WORKING TREE` and the `sops` error above it: your key or cloud session isn't available. Fix that and re-run.

**A git command stops with "… names a key service that this clone does not allow"**
The file names a KMS key, a Vault or another key service that is not on the list of this clone, and `sops` was not started for it. A teammate added a key service to `.sops.yaml`? Then run the `git config --local --add sops-git-filters.allow '…'` line the message printed and repeat the command (after a checkout or pull that stopped half-way: [the way back](#when-sops-cannot-decrypt-preflight-and-recovery)). You did not expect that key service, or the file comes from a branch of someone you do not know? Then do not: that is what the list is for. See [Allowed key services](#allowed-key-services).

**`git add` or `rekey.sh` fails with ".sops.yaml gives … a key service that this clone does not allow"**
`sops` encrypted for a key service that the `.sops.yaml` of your working tree names and the list of this clone does not. If you added it: run the printed line and repeat. If you did not: someone changed `.sops.yaml`, and `sops` has already contacted that service ([Allowed key services](#allowed-key-services), "What the list cannot check beforehand").

**`git status`, `git add` or `git commit` fails with "cannot decrypt the version of … that git holds"**
To know whether a secret changed, the clean filter decrypts the stored version. That failed, and the `sops` message above the error says why: usually a session with the key service that expired (AWS: `aws sso login`; GCP: `gcloud auth application-default login`; Azure: `az login`; Vault: `vault login`) or a key `sops` cannot find (age: `SOPS_AGE_KEY_FILE`, on macOS see [step 1 of the walkthrough](#setup-walkthrough); PGP: the secret key in your gpg keyring). The lines under the error name what to check for the kinds of key this file uses. Git runs the filter for every SOPS-managed file whose timestamp changed, so one touched secret is enough to stop these commands until decryption works again. The filter does not re-encrypt blindly: that would show unchanged secrets as modified and commit them again. `SOPS_FILTER_FORCE_REENCRYPT=1 git add <file>` re-encrypts on purpose; commit without the variable (see [How it works](#how-it-works)).

`git add` worked and `git commit` fails this way, with keys that work for other files? Then the rule for that path in `.sops.yaml` may not list your key. `sops` encrypts with the public keys of the rule, so you can add a secret for a rule you are not a recipient of (a `prod/` rule for the deploy key, say), but not decrypt it, and git checks the file again at the commit. Have a recipient add the file, or commit what is staged with `SOPS_FILTER_FORCE_REENCRYPT=1 git commit` (not with `-a`, which would re-encrypt every managed file it stages). Git checks the file again whenever its timestamp changes, and each check fails the same way while the plaintext is in the working tree. Once you no longer need it there, put the ciphertext git holds in its place, from the top of the working tree: `git cat-file blob :0:<file> > <file> && git add <file>`. The filter takes that copy without a key.

**`git add` or `git status` fails with "… is a SOPS document that does not decrypt with your keys"**
The working copy holds ciphertext, but not the version git holds, and `sops` cannot decrypt it (its message is above the error). Usually the file was copied from another project and is encrypted for that project's keys, or it was edited by hand and its MAC no longer matches. Stored as it is, it would break the next checkout of everyone who cannot decrypt it, so the filter refuses it. Decrypt it where its keys are and save the plaintext in its place: `git add` then encrypts it for the recipients in `.sops.yaml`. Or get back the version git holds: as ciphertext, with no key needed, `git cat-file blob <id> > <file>`; decrypted (needs your keys), `rm <file> && git checkout -- <file>`. Without your keys the checkout fails and leaves the file deleted. The error prints both commands with the object id and the full path filled in, ready to paste. In the git commands a name with a character git takes for a wildcard (`*`, `?`, `[`, `\`) comes as `':(literal)<path>'`: as a plain pathspec, `[ab].env` names `a.env` too, and the checkout would throw away its edits. A name with a control character comes as `$'<path>'`, with C-style escapes, which bash and zsh read as the same path. A SOPS document that does decrypt with your keys is taken like any edit: its plaintext is encrypted for `.sops.yaml`, and the working copy keeps the ciphertext until you check the file out again. Without your keys, the same error stops `git status`, `git diff`, `git add` and `git commit -a` when the working copy holds ciphertext that git no longer holds, for example in a clone where `install.sh` could not decrypt, after a command that moves the index and leaves the working tree alone (`git reset HEAD~1`, `git reset <commit> -- <file>`, `git restore --staged --source=<commit>`, `git read-tree`). That is on purpose: stored as it is, the stale copy could replace a newer secret. Make the keys available (the file then shows as modified, which it is), put the blob git holds in its place with the `git cat-file` command above, or undo the command that moved the index.

**Every `git status` shows my secret file as modified**
With dotenv format, check for blank lines (not representable: the round-trip comparison then never matches; use `#` separator lines) and for a missing newline at the end of the file. Otherwise you are likely running an older clean filter: update, re-run `install.sh` and re-add the file once.

**A file got double-encrypted (ciphertext inside ciphertext)**
Older versions of the clean filter did this when ciphertext sitting in the working tree was `git add`-ed after the filters were configured. The current filter never encrypts a SOPS document again: it stores the ciphertext git holds unchanged, and decrypts any other SOPS document first. To repair a blob from before: `git show :file | sops decrypt --input-type <fmt> --output-type <fmt2> --filename-override file` repeatedly until you see actual plaintext, write that to the working tree, `git add`.

**Repo directory moved/renamed and filters broke**
They no longer break: the commands in `.git/config` hold no path to the repository or to the tool; they find the installed copy when they run. If you migrated from an older setup, run `install.sh` once to rewrite them.

**A line says "git runs the installed copy, version X, but … holds Y"**
You updated the tool (a submodule bump, a new vendored copy) and `install.sh` has not run in this clone since. Git still runs the older copy under `.git/`. Run `install.sh` from a checkout you trust. No line appears when the checkout is older than the copy (an old branch, a bisect), nor when it holds other scripts under the same version: `check.sh` finds those too (see [Checking a clone](#checking-a-clone)).

**`git add` or `git checkout` fails with ".../sops-git-filters/clean-filter.sh: No such file or directory" (or `smudge-filter.sh`)**
The git settings are there but the copy of the scripts inside the git directory is not (the git directory was rebuilt, or the settings were copied from another clone). Run `install.sh`. Nothing was staged in plaintext: a filter that cannot run stops git.

**`git rebase` stops with "Your local changes to the following files would be overwritten by merge" on a secret you did not edit**
The permission hook chmod-ed the file after git checked it out, and git read the new inode change time as a local change. This happened now and then, when the chmod fell into a later second than the checkout. Re-run `install.sh` (it sets `core.trustctime=false`), then `git rebase --continue`.

**`git stash` / pre-commit stash conflicts on secret files**
The filter compares against the index specifically to keep stash blobs identical, which is what the [pre-commit](https://pre-commit.com) framework's stash needs. `git stash pop` itself is a three-way merge: if the secret changed on both sides (a newer commit, or `git stash --keep-index` with staged and unstaged edits), it needs `merge=sops` on that path like any other merge. See [Merging secrets](#merging-secrets).

**`git pull`, `git checkout` or `git rebase` stops with "smudge filter sops failed" under a key or credentials error from `sops`**
`sops` could not decrypt, and git had already removed the working copy of the secret. Do not commit or stash now. The way back is under [When sops cannot decrypt](#when-sops-cannot-decrypt-preflight-and-recovery); `preflight.sh` tells you beforehand.

**`git merge`, `rebase`, `cherry-pick` or `stash pop` dies with "smudge filter sops failed", and `sops` complains about the document, not about keys**
Both sides changed a secret and the path has no `merge=sops`: git merged the ciphertext and wrote conflict markers into it. Get back to a clean state (`git checkout -- <file>` restores the working copy; `git rebase --abort` if a rebase is in progress), add `merge=sops` to the path in `.gitattributes`, re-run `install.sh`, and merge again.

**Guard blocks a commit but `git show :file` looks encrypted**
The guard wants a *completely* encrypted SOPS document in the format set in `.sops-filter.conf`: one `ENC[...]` value under `"data"` (json), or every value and comment as `ENC[...]` (dotenv). A blob with one value in clear or with extra keys is refused: rebuild it with `git add --renormalize -- <file>`. When the guard calls it "a SOPS document" (ciphertext in a shape the check refuses, such as keys both in `key_groups` and outside it) and its working copy holds that ciphertext too (a clone that never decrypted it), decrypt that first: `sops decrypt --in-place --input-type json --output-type binary <file>` (dotenv: `--input-type dotenv --output-type dotenv`). `git add` never encrypts ciphertext again. A blob that is encrypted in the *other* storage format is reported separately ("stored in the other format"): that is a format change that was not finished, see [Storage formats](#storage-formats-json-vs-dotenv). The guard also names files you did not touch in this commit: it checks everything that is tracked.

**`install.sh` ends with "STORED IN THE OTHER FORMAT" (exit status 3)**
`.sops-filter.conf` names one storage format and git still holds the listed files in the other one. Nothing leaked. Re-encrypt them as described under [Storage formats](#storage-formats-json-vs-dotenv) and commit.

**`install.sh` ends with "NOT ENCRYPTED IN GIT" (exit status 3)**
The filters and hooks are installed, but the listed files are tracked in plaintext: they were committed before the filter existed, or from a clone that never ran `install.sh`. Run `git add --renormalize -- <file>`, commit, and rotate those secrets: the plaintext stays in history. A file the report calls "a SOPS document" is ciphertext in a shape the check refuses, and `install.sh` left its working copy as it was: decrypt it in place first, with the command the report prints.

**`install.sh` ends with "ATTRIBUTE LINES THAT NO COMMIT CARRIES" (exit status 3)**
A file that no commit carries, usually `.git/info/attributes`, has a line that can change the filter attribute of a path, for example `.env -filter` left from debugging. `git add` obeys it and stages that file in plaintext, and `install.sh` does not see the file as SOPS-managed. The encryption guard blocks every commit while the line is there. Remove the lines it names (what a path needs belongs in `.gitattributes`, in a commit), run `install.sh` again and re-stage the secrets with `git add --renormalize -- <file>`. See [The pre-commit guard](#the-pre-commit-guard).

**`install.sh` stops with "unknown argument"**
`install.sh` takes no argument but `--help`, and changed nothing. To check a clone, run `check.sh` (see [Checking a clone](#checking-a-clone)); if a flag is from the README of a newer release, update the tool first.

**`git add` fails with "sops did not encrypt … completely"**
`sops` returned a document with content in clear, and the clean filter refused it. The matching `.sops.yaml` rule has `encrypted_regex`, `unencrypted_regex`, `encrypted_suffix` or `unencrypted_suffix` (give the SOPS-managed paths a rule of their own without those), a dotenv key ends in `_unencrypted`, or `sops` is 3.10.2 or older. The line that starts with `Found:` says what the check saw. If it is "a key in the sops metadata that sops does not write", your `sops` is newer than this tool knows: update sops-git-filters. The guard and `install.sh` give the same reason next to each file they list.

**`git add`, `git status` or `git commit` fails with "holds NUL bytes"**
The file is binary (a keystore, a DER certificate) or UTF-16 text. Its content cannot pass through this tool, which would store it without the NUL bytes, so it is refused. Store a text form (base64, PEM, UTF-8), or take `filter=sops` off that path and encrypt the file with `sops` by hand. Before v2.1.0 such a file was stored damaged with exit status 0: if you have one in git, restore the original from a backup, not from git.

**`install.sh` ends with "NUL BYTES IN THE CONTENT" (exit status 3)**
The stored version of the listed files decrypts to content with NUL bytes; it was written to git without this tool's clean filter. `install.sh` left the working copy as ciphertext instead of writing it damaged. See the entry above.

**`install.sh` ends with "NOT DECRYPTED: REACHED THROUGH A LINK" (exit status 3)**
The working copy of these secrets still holds the ciphertext git holds, but it is a symbolic link, it lies in a directory that is a symbolic link (a shared or dotfiles folder, say), or it has a second name (a hard link). Writing the plaintext there would put it where the link leads, possibly outside the working tree, where `.gitignore` does not reach, so `install.sh` leaves it encrypted. The permission hooks do not follow a symbolic link either. Git does not write through a symbolic link either: `git status` lists such a path as deleted (` D`) or as a type change (` T`). Put the file itself in its place (for a hard link, a copy: `cp <file> <file>.new && mv <file>.new <file>`), or the directory itself instead of the link, and run `install.sh` again.

**`install.sh` ends with "NOT DECRYPTED: FILE NOT REPLACED" (exit status 3)**
`install.sh` writes the plaintext into a new file of mode `0600` under the git directory, gives it the group of the working copy, and then moves it over the working copy. For the listed files that failed, usually because you cannot write to their directory, or the working copy has a group you are not a member of (`chgrp` refuses it); the message above the list says why. Their working copy still holds the ciphertext git holds. Fix the cause and run `install.sh` again.

**`install.sh` ends with "HARDENING OF FILE MODES FAILED" (exit status 3)**
`harden-permissions.sh` failed (its message is above: a file it could not `chmod`, an invalid `SOPS_FILE_MODE` in `.sops-filter.conf`), or its installed copy is missing. Decrypted secrets may still be readable by group and others. Fix what it reports and run `install.sh` again.

**`install.sh` says git runs the hooks "from a directory that is not its own"**
`core.hooksPath` (or a symlinked `.git/hooks`) points at a directory that other repositories use too. `install.sh` does not write into a directory it shares with others. The filters work all the same; only the step that sets secrets back to `0600` after a checkout, merge, rebase or commit is missing. Add the line that `install.sh` prints to your own hooks in that directory, or run `harden-permissions.sh` by hand. The line runs the copy that `install.sh` put inside the git directory of the repository at hand and does nothing where there is none. If you added the line that v2.1.0 printed (it named one repository by its absolute path), replace it: that one runs a script of the working tree.

**`git add` fails with "cannot be stored in the dotenv format"**
The file has a line the dotenv format would store in clear or not at all; the message names the line number. See [what the dotenv format refuses](#storage-formats-json-vs-dotenv).

**`install.sh` stops with "sops X.Y.Z is too old"**
Install `sops` 3.13.0 or newer. Older versions do not keep to the Vault addresses a clone allows, those before 3.12 cannot decrypt with a post-quantum age key, and those up to 3.10.2 can store a whole file unencrypted (see [Requirements](#requirements)).

**`git diff` errors with "unable to read files" on encrypted paths**
Diffing managed files requires decryption (git routes the blobs through the smudge filter); without keys it fails loudly (list changed files with `git diff --stat` or `--no-textconv` instead). Re-run `install.sh` after key setup.

**Why is `diff.sops.textconv` set to `cat`?**
Git materializes textconv temp files *through the smudge filter*, so textconv already receives plaintext. `cat` is the switch that makes git use that path instead of diffing the raw ciphertext blobs. A `sops decrypt` textconv would double-decrypt and error.

## FAQ

**Why not git-crypt?** git-crypt sees little maintenance, is built around GPG, encrypts all or nothing per file pattern, and has no support for KMS or cloud identities. SOPS supports age and every major KMS, multi-recipient key groups and key rotation (`updatekeys`), and its crypto is audited and actively maintained. The filters work the same way in daily use.

**Why not transcrypt?** Same core idea (OpenSSL and filters), but with one shared symmetric passphrase: no per-person or cloud-identity access, no separate break-glass key, and rotation means re-keying everyone at once.

**Why store JSON instead of SOPS YAML?** The clean filter treats file content as opaque (`--input-type binary`), so the *stored* representation must carry SOPS metadata alongside an arbitrary payload, and JSON is SOPS's canonical container for that. For `KEY=value` files the `dotenv` format is available and keeps git-side diffs partially readable.

**Can I mix formats per file?** Not currently: there is one `SOPS_STORE_FORMAT` per repo.

**Does this work with worktrees/submodules as the *secret* repo?** Yes. Everything resolves paths via `git rev-parse`, and `install.sh` targets whatever repo you run it from (it refuses to configure its own checkout and picks the superproject instead). A new linked worktree works as is, with either layout: the filter and the hooks find the installed copy in the common git directory, which all worktrees share, so secrets are decrypted and `0600` straight after `git worktree add`. With the submodule layout the tool's own directory is empty in a new worktree until `git submodule update --init` runs there; you need that only to start `install.sh`, `rekey.sh` or `preflight.sh` from that worktree. (Before v3.0.0, `git status` and `git add` failed there until the submodule was initialised.)

## Tests

```sh
tests/run.sh            # everything
tests/run.sh guard      # only the tests whose name contains "guard"
```

Needs `git`, `sops` and `age-keygen` on PATH. Every test builds a throwaway repository with a throwaway age key. The tests in `tests/test_pgp.sh` take throwaway PGP keys instead, in a GnuPG home of their own under `/tmp` (gpg-agent puts its sockets there, and the test directory is too long a path for one on macOS); they need `gpg` and skip themselves without it. The runner restarts itself in an empty environment, so it reads nothing from your own git, sops, AWS or GnuPG configuration, and it never touches the network: the one test that needs a key service runs a fake Vault on 127.0.0.1, with python 3, and skips itself where there is none. `SGF_TOOL_DIR=<other checkout> tests/run.sh` runs the same tests against the scripts of another checkout, which is how a fix is shown to fail before and pass after. `SGF_AGE_KEYS=classic` or `pq` picks the kind of age key the tests make (X25519, or post-quantum, which needs age 1.3.0); not set, they take what `age-keygen` writes by itself.

Six tests drive the [pre-commit](https://pre-commit.com) framework (or `prek`) and are skipped when neither is on PATH. Three of them check `.pre-commit-hooks.yaml`: the framework validates it, and a repository set up as installation option C takes the guard from it, before a commit and before a merge commit. `SGF_HOOK_RUNNER=prek` picks the one to use, and `SGF_NO_SKIP=1` turns a skipped test into a failure, except for the tests that `SGF_ALLOW_SKIP` names (test names, separated by spaces). A selection that matches no test fails too. A test of something the system at hand lacks skips itself: a git feature newer than that git, Unix file modes, symbolic links, a file name the file system cannot hold.

CI (`.github/workflows/tests.yml`) runs shellcheck and the suite on Linux and macOS, with the oldest `sops` that `install.sh` accepts and with a current one, each with X25519 and with post-quantum age keys. It downloads `sops`, `age`, `prek` and shellcheck from their GitHub releases and checks each file against a SHA-256 pinned in the repository before using it (shellcheck's in the workflow, the others in `tests/ci-install-tools.sh`). The hook tests run there with that `prek`, and `SGF_NO_SKIP=1` is set: a test that skips itself fails the job. One more job sets `core.autocrlf=true`, adds this repository as a submodule of a new repository, runs `install.sh` from it and commits a secret with the guard as the pre-commit hook: it fails when a script is checked out with CRLF line endings. And one runs the action of `action.yml` from the checkout (`uses: ./`) on Linux, macOS and Windows: it must pass a clone of a repository whose secret the clean filter encrypted, and fail the same clone once a plaintext secret is committed there. It is not a required check.

A second workflow (`.github/workflows/rolling.yml`) runs the suite every Saturday on Linux and macOS with the newest `sops`, `age`, `git`, bash, gawk and `prek` from nixpkgs, and the hook tests once more with the original `pre-commit` from PyPI, so a release that breaks the filters shows here first. GitHub disables its schedule after 60 days without activity in this repository, so the run fails on the last two Saturdays before that day; `gh workflow enable rolling.yml` turns it on again afterwards.

Three more jobs run the suite where the scripts meet other tools, also with both kinds of key. The Windows and Alpine jobs are required checks, like the Linux and macOS ones. The git 2.18 job is not: it installs from the package repository of Alpine 3.8, which can disappear.

- **Windows**, in Git Bash, with the Windows builds of `git`, `sops`, `age` and `prek`. The tests of what NTFS does not have skip themselves (file modes, symbolic links, file names with `:` and the like, see [Limitations](#limitations)).
- **Alpine Linux**, where `awk`, `sed`, `grep`, `find` and the rest are busybox. The job checks that `awk` is busybox's. It has no python, so the test with the fake Vault skips itself.
- **git 2.18**, the oldest git the scripts support: the git package of Alpine 3.8, with bash 4.4 and busybox 1.28. The job checks the version. The tests of what needs a newer git skip themselves (see [Requirements](#requirements)), and so do the hook tests that commit through `prek`, which from 0.5.4 on runs `git diff --no-relative` (git 2.28).

In the Windows, Alpine and git 2.18 jobs `SGF_ALLOW_SKIP` names the tests that may skip there, one by one: any other test that skips itself still fails the job.

## Code review by Greptile

Greptile reviews a pull request only when it is asked: write a comment on the pull request
that says `@greptileai` (a focus may follow, for example "`@greptileai` check the migration").
It does not review by itself: `greptile.json` sets `"autoReview": []`, and a repository's file
wins over the setting in Greptile's dashboard. Ask for a review when a pull request is big,
complex or critical; a small one does not need it.

## License

[MIT](LICENSE)
