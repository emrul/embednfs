#!/usr/bin/env bash
set -euo pipefail

NFS4J_REPO_URL="${NFS4J_REPO_URL:-https://github.com/PeronGH/nfs4j.git}"
PINNED_NFS4J_REF="9d433b98bf56ea6d5cf791388c9d75ad32d5d0f2"
NFS4J_REF="${NFS4J_REF:-${PINNED_NFS4J_REF}}"
NFS4J_CACHE_DIR="${NFS4J_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/embednfs/nfs4j}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log() {
  printf '==> %s\n' "$*" >&2
}

fail() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "required command not found: $1"
  fi
}

verify_sha256() {
  local actual
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$1" | cut -d' ' -f1)"
  else
    require_cmd shasum
    actual="$(shasum -a 256 "$1" | cut -d' ' -f1)"
  fi
  [[ "${actual}" == "$2" ]] || fail "checksum mismatch for $1: expected $2, got ${actual}"
}

require_cmd git

if [[ -e "${NFS4J_CACHE_DIR}" && ! -d "${NFS4J_CACHE_DIR}/.git" ]]; then
  fail "${NFS4J_CACHE_DIR} exists but is not a git checkout; choose a different NFS4J_CACHE_DIR"
fi

if [[ ! -d "${NFS4J_CACHE_DIR}/.git" ]]; then
  log "Cloning ${NFS4J_REPO_URL} into ${NFS4J_CACHE_DIR}"
  mkdir -p "$(dirname "${NFS4J_CACHE_DIR}")"
  git clone "${NFS4J_REPO_URL}" "${NFS4J_CACHE_DIR}" 1>&2
fi

origin_url="$(git -C "${NFS4J_CACHE_DIR}" remote get-url origin 2>/dev/null || true)"
if [[ -z "${origin_url}" ]]; then
  fail "${NFS4J_CACHE_DIR} has no origin remote"
fi
if [[ "${origin_url}" != "${NFS4J_REPO_URL}" ]]; then
  fail "${NFS4J_CACHE_DIR} points at ${origin_url}, expected ${NFS4J_REPO_URL}; override NFS4J_CACHE_DIR or clean the cache"
fi

if [[ -n "$(git -C "${NFS4J_CACHE_DIR}" status --porcelain)" ]]; then
  fail "${NFS4J_CACHE_DIR} has uncommitted changes; clean it or choose a different NFS4J_CACHE_DIR"
fi

current_ref="$(git -C "${NFS4J_CACHE_DIR}" rev-parse HEAD)"
if [[ "${current_ref}" != "${NFS4J_REF}" ]]; then
  if ! git -C "${NFS4J_CACHE_DIR}" cat-file -e "${NFS4J_REF}^{commit}" 2>/dev/null; then
    log "Fetching ${NFS4J_REPO_URL}"
    git -C "${NFS4J_CACHE_DIR}" fetch --tags origin 1>&2
  fi
  if ! git -C "${NFS4J_CACHE_DIR}" cat-file -e "${NFS4J_REF}^{commit}" 2>/dev/null; then
    fail "pinned ref ${NFS4J_REF} is not available in ${NFS4J_CACHE_DIR}"
  fi
  log "Checking out ${NFS4J_REF}"
  git -C "${NFS4J_CACHE_DIR}" checkout --detach "${NFS4J_REF}" 1>&2
fi

artifact_dir="${NFS4J_CACHE_DIR}/basic-client/target"
patch_hash=unpatched
if [[ "${NFS4J_REF}" == "${PINNED_NFS4J_REF}" ]]; then
  patch_hash="$(git hash-object "${SCRIPT_DIR}/nfs4j-forechannel.patch")"
fi
commit="$(git -C "${NFS4J_CACHE_DIR}" rev-parse HEAD)"
cached_jar="${artifact_dir}/embednfs-nfs4j-${commit}-${patch_hash}.jar"
if [[ -s "${cached_jar}" ]]; then
  printf '%s\n' "${cached_jar}"
  exit 0
fi

require_cmd mvn
build_dir="${NFS4J_CACHE_DIR}"
maven_options=()
if [[ "${NFS4J_REF}" == "${PINNED_NFS4J_REF}" ]]; then
  # The pinned harness sends 1 MiB writes. Give its session room for those
  # operations and their RPC framing while preserving a clean source checkout.
  build_dir="$(mktemp -d "${TMPDIR:-/tmp}/embednfs-nfs4j-build.XXXXXX")"
  trap 'rm -rf -- "${build_dir}"' EXIT
  git -C "${NFS4J_CACHE_DIR}" archive HEAD | tar -x -C "${build_dir}"
  git -C "${build_dir}" apply "${SCRIPT_DIR}/nfs4j-forechannel.patch"

  # Maven Central serves the general dependencies. The pinned dCache artifacts
  # are installed separately so a dCache repository outage cannot block builds.
  dependency_cache="${artifact_dir}/embednfs-maven"
  mkdir -p "${dependency_cache}"
  settings="${build_dir}/settings.xml"
  cat >"${settings}" <<'XML'
<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">
  <mirrors>
    <mirror>
      <id>central</id>
      <mirrorOf>external:*</mirrorOf>
      <url>https://repo.maven.apache.org/maven2/</url>
    </mirror>
  </mirrors>
</settings>
XML
  maven_options=(-B -ntp -s "${settings}" "-Dmaven.repo.local=${dependency_cache}")
  if [[ ! -s "${dependency_cache}/org/dcache/oncrpc4j-core/3.3.0/oncrpc4j-core-3.3.0.jar" ]]; then
    log "Building ONCRPC4J 3.3.0 from its release tag"
    source_dir="${build_dir}/oncrpc4j"
    git clone --quiet --depth 1 --branch oncrpc4j-3.3.0 https://github.com/dCache/oncrpc4j.git "${source_dir}" 1>&2
    [[ "$(git -C "${source_dir}" rev-parse HEAD)" == f2a1df6fc0f550b01bb4943be1c5a938eccb4695 ]] || fail "ONCRPC4J release tag has moved"
    mvn "${maven_options[@]}" -f "${source_dir}/pom.xml" -pl oncrpc4j-core -am -DskipTests install 1>&2
  fi
  if [[ ! -s "${dependency_cache}/com/sleepycat/je/7.3.7/je-7.3.7.jar" ]]; then
    require_cmd curl
    log "Caching Berkeley DB Java Edition 7.3.7 from Oracle"
    oracle_je="https://download.oracle.com/maven/com/sleepycat/je/7.3.7/je-7.3.7"
    curl -fsSL --retry 2 --max-time 60 "${oracle_je}.jar" -o "${build_dir}/je.jar"
    curl -fsSL --retry 2 --max-time 60 "${oracle_je}.pom" -o "${build_dir}/je.pom"
    verify_sha256 "${build_dir}/je.jar" df9611f6b7227ed232f747e014c9fb0ce3425b88b0a57ca1219fd2fbc37bbae6
    verify_sha256 "${build_dir}/je.pom" 2cd39d71c7ac032853563f0785950b6c0b66cde3e7cd1f3bedf7400db7a6dc66
    mvn "${maven_options[@]}" org.apache.maven.plugins:maven-install-plugin:3.1.1:install-file \
      "-Dfile=${build_dir}/je.jar" "-DpomFile=${build_dir}/je.pom" 1>&2
  fi
fi

log "Building nfs4j basic-client"
(
  cd "${build_dir}"
  mvn ${maven_options[@]+"${maven_options[@]}"} -pl basic-client -am -DskipTests package 1>&2
)

jar_path="$(find "${build_dir}/basic-client/target" -maxdepth 1 -type f -name '*-jar-with-dependencies.jar' | sort | head -n 1)"
if [[ -z "${jar_path}" ]]; then
  fail "failed to locate nfs4j basic-client jar-with-dependencies"
fi

mkdir -p "${artifact_dir}"
staged_jar="$(mktemp "${artifact_dir}/embednfs-nfs4j.XXXXXX")"
cp "${jar_path}" "${staged_jar}"
mv "${staged_jar}" "${cached_jar}"

printf '%s\n' "${cached_jar}"
