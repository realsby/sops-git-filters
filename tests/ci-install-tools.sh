#!/usr/bin/env bash

# ╔══════════════════════════════════════════════════════════════════╗
# ║  Fetch sops, age and prek for the test run                       ║
# ║                                                                  ║
# ║    tests/ci-install-tools.sh <sops version> <destination dir>    ║
# ║                                                                  ║
# ║  Downloads the release binaries of sops, age and prek from       ║
# ║  GitHub and puts sops, age, age-keygen and prek into             ║
# ║  <destination dir>. prek runs the pre-commit hooks in the tests  ║
# ║  of tests/test_precommit.sh. Linux, macOS and Windows (Git       ║
# ║  Bash, where the files get the .exe suffix).                     ║
# ║                                                                  ║
# ║  Every file is checked against a SHA-256 pinned in this script   ║
# ║  BEFORE it is made executable or unpacked. A release tag is a    ║
# ║  mutable pointer; the checksum is what pins the content.         ║
# ║                                                                  ║
# ║  To add a version: add its checksums below. For sops take them   ║
# ║  from sops-v<version>.checksums.txt in the release; age ships    ║
# ║  no checksum file, so download each archive (.tar.gz, .zip on    ║
# ║  Windows) and run sha256sum;                                     ║
# ║  prek publishes <archive>.sha256 next to each archive.           ║
# ╚══════════════════════════════════════════════════════════════════╝

set -euo pipefail

if [[ $# -ne 2 ]]; then
	echo "Usage: $0 <sops version> <destination dir>" >&2
	exit 2
fi
SOPS_VERSION="$1"
DEST="$2"
AGE_VERSION="1.4.0"
PREK_VERSION="0.6.1"

# PREK_TARGET: the name prek gives the platform in its archive names. On
# Linux the static (musl) build, which runs on any distribution, Alpine
# too. Windows means Git Bash (MSYS2): uname -s says MINGW64_NT-10.0-...;
# the programs there are .exe files, and age and prek come as zip files.
EXE=""
case "$(uname -s)-$(uname -m)" in
Linux-x86_64) OS=linux ARCH=amd64 PREK_TARGET=x86_64-unknown-linux-musl ;;
Linux-aarch64 | Linux-arm64) OS=linux ARCH=arm64 PREK_TARGET=aarch64-unknown-linux-musl ;;
Darwin-arm64) OS=darwin ARCH=arm64 PREK_TARGET=aarch64-apple-darwin ;;
Darwin-x86_64) OS=darwin ARCH=amd64 PREK_TARGET=x86_64-apple-darwin ;;
MINGW*-x86_64 | MSYS*-x86_64) OS=windows ARCH=amd64 PREK_TARGET=x86_64-pc-windows-msvc EXE=.exe ;;
*)
	echo "ci-install-tools: unsupported platform $(uname -s)-$(uname -m)" >&2
	exit 1
	;;
esac

# pinned_sha256 <tool>-<version>-<os>-<arch>
pinned_sha256() {
	case "$1" in
	sops-3.13.0-linux-amd64) echo f2e5ed5e57376789b0e12793adc848e54c2338906e51392246dd03461b320157 ;;
	sops-3.13.0-linux-arm64) echo ca39dc61be763583c12690e4c55883449c6997274f5c24757f1fd86f7e47acd8 ;;
	sops-3.13.0-darwin-arm64) echo f2ec6a0f5f22aaef3723e5898d921751bc113834dd3d3b1af9c59ca18794069c ;;
	sops-3.13.0-darwin-amd64) echo 9020a2369bb348fc94cbaddc086c2e6b0b86c83beef0d5ac6e60d7db6d8c257f ;;
	sops-3.13.0-windows-amd64) echo b71e99f7701502c32d8d919ebccb89bb895a27837218402b61c7318c774bd409 ;;
	sops-3.13.3-linux-amd64) echo e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b ;;
	sops-3.13.3-linux-arm64) echo 53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77 ;;
	sops-3.13.3-darwin-arm64) echo b97c0d434aab577dc40310e8d22ff9e45eef4c80638ab978daae9b4681c59286 ;;
	sops-3.13.3-darwin-amd64) echo 42162d5cef10b74fcf80a045a70e658d7ce6e63d6ea1be6f347e44015714468d ;;
	sops-3.13.3-windows-amd64) echo a4a9a398858fe8b2ef72d9686d930bf7c5cece9be74ad83ac3b53cfdd70e6b1c ;;
	age-1.4.0-linux-amd64) echo 63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd ;;
	age-1.4.0-linux-arm64) echo 2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436 ;;
	age-1.4.0-darwin-arm64) echo 4df1e454ac5385da12332df159e74c1c834cd59aac80dc084d0dcac3a9ce4876 ;;
	age-1.4.0-darwin-amd64) echo 1e85787809b37cd1917f67029f47f47ee9c9940545beb1f60e08ee5feac3fade ;;
	age-1.4.0-windows-amd64) echo 127128b0b996b289f83515cf623665c720260cbfbb3546fbf5954e5f50b7b45f ;;
	prek-0.6.1-linux-amd64) echo 438cfd5f6d9eb0e9159c62132e45bd988d352858ee60a0dc2d5edb47729d512e ;;
	prek-0.6.1-linux-arm64) echo fd0c04a65fbfa32ad9be76de1ec8c22959dd7f1e2aab36718bfdd21ce5c50cc8 ;;
	prek-0.6.1-darwin-arm64) echo eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8 ;;
	prek-0.6.1-darwin-amd64) echo c33d0ed219970ee3eb1bd0c3ff62743bf60bec29018addaaabb97a4bc02b1dfa ;;
	prek-0.6.1-windows-amd64) echo 7dffc5584ae903ea91263cc9c4f79cd74a0bc1b7e568fad863991773a2f35aaf ;;
	*) return 1 ;;
	esac
}

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

# fetch <url> <file> <pin name> : download, then verify or stop
fetch() {
	local url="$1" file="$2" pin="$3" expected actual
	if ! expected="$(pinned_sha256 "${pin}")"; then
		echo "ci-install-tools: no checksum pinned for ${pin}" >&2
		exit 1
	fi
	curl --fail --silent --show-error --location --retry 3 --output "${file}" "${url}"
	actual="$(sha256_of "${file}")"
	if [[ "${actual}" != "${expected}" ]]; then
		echo "ci-install-tools: CHECKSUM MISMATCH for ${url}" >&2
		echo "  expected ${expected}" >&2
		echo "  got      ${actual}" >&2
		exit 1
	fi
	echo "verified ${pin} (${actual})"
}

# unpack_zip <archive> <directory> <file in the archive...>
# For Windows, with the tar.exe that Windows itself brings (bsdtar), which
# reads zip files. Git Bash has nothing for them: its own tar is GNU tar,
# and Git for Windows dropped unzip in 2.56.1.windows.2.
unpack_zip() {
	local archive="$1" dir="$2"
	shift 2
	"$(cygpath -S)/tar.exe" -xf "${archive}" -C "${dir}" "$@"
}

mkdir -p "${DEST}"
DOWNLOADS="$(mktemp -d)"
trap 'rm -rf "${DOWNLOADS}"' EXIT

# sops names its Windows binary sops-v<version>.amd64.exe, not
# sops-v<version>.windows.amd64.
if [[ "${OS}" == "windows" ]]; then
	sops_asset="sops-v${SOPS_VERSION}.${ARCH}.exe"
else
	sops_asset="sops-v${SOPS_VERSION}.${OS}.${ARCH}"
fi
fetch "https://github.com/getsops/sops/releases/download/v${SOPS_VERSION}/${sops_asset}" \
	"${DOWNLOADS}/sops${EXE}" "sops-${SOPS_VERSION}-${OS}-${ARCH}"
install -m 0755 "${DOWNLOADS}/sops${EXE}" "${DEST}/sops${EXE}"

if [[ "${OS}" == "windows" ]]; then
	fetch "https://github.com/FiloSottile/age/releases/download/v${AGE_VERSION}/age-v${AGE_VERSION}-${OS}-${ARCH}.zip" \
		"${DOWNLOADS}/age.zip" "age-${AGE_VERSION}-${OS}-${ARCH}"
	unpack_zip "${DOWNLOADS}/age.zip" "${DOWNLOADS}" age/age.exe age/age-keygen.exe
else
	fetch "https://github.com/FiloSottile/age/releases/download/v${AGE_VERSION}/age-v${AGE_VERSION}-${OS}-${ARCH}.tar.gz" \
		"${DOWNLOADS}/age.tar.gz" "age-${AGE_VERSION}-${OS}-${ARCH}"
	tar -xzf "${DOWNLOADS}/age.tar.gz" -C "${DOWNLOADS}" age/age age/age-keygen
fi
install -m 0755 "${DOWNLOADS}/age/age${EXE}" "${DEST}/age${EXE}"
install -m 0755 "${DOWNLOADS}/age/age-keygen${EXE}" "${DEST}/age-keygen${EXE}"

if [[ "${OS}" == "windows" ]]; then
	fetch "https://github.com/j178/prek/releases/download/v${PREK_VERSION}/prek-${PREK_TARGET}.zip" \
		"${DOWNLOADS}/prek.zip" "prek-${PREK_VERSION}-${OS}-${ARCH}"
	mkdir "${DOWNLOADS}/prek-${PREK_TARGET}"
	unpack_zip "${DOWNLOADS}/prek.zip" "${DOWNLOADS}/prek-${PREK_TARGET}" prek.exe
else
	fetch "https://github.com/j178/prek/releases/download/v${PREK_VERSION}/prek-${PREK_TARGET}.tar.gz" \
		"${DOWNLOADS}/prek.tar.gz" "prek-${PREK_VERSION}-${OS}-${ARCH}"
	tar -xzf "${DOWNLOADS}/prek.tar.gz" -C "${DOWNLOADS}" "prek-${PREK_TARGET}/prek"
fi
install -m 0755 "${DOWNLOADS}/prek-${PREK_TARGET}/prek${EXE}" "${DEST}/prek${EXE}"

"${DEST}/sops${EXE}" --disable-version-check --version | head -1
"${DEST}/age${EXE}" --version
"${DEST}/prek${EXE}" --version
