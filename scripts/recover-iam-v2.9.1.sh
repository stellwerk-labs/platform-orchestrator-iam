#!/usr/bin/env bash
# Complete the exact retained v2.9.1 build. The draft is promoted separately.
set -euo pipefail
umask 077
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/publication-tools.sh
source "$root/scripts/publication-tools.sh"
mode="${1:?expected prepare, verify-inputs, complete or verify-completion}"
work="$(realpath -m "${2:?evidence directory required}")"
repo=stellwerk-labs/platform-orchestrator-iam
image=ghcr.io/$repo
tag=v2.9.1
source_sha=3beafe7d164ab7bec70e36097574052bb95254fb
recovery_parent=3059a38db76f68de56ece880e47ae9111fcb01b3
recovery_predecessor=7581792fd387aa24157e85b77a1db5faec6b4459
index=sha256:f3b084890cc7685441e18fe5954a8323082492ba6fa9342f6ef6a875c1209854
amd=sha256:9391f1698db3c72df6ff41b6eb0468d9363375e2c5ad6dc92eba48e0c20bcfed
arm=sha256:64e5569ccd9d1cd5d85a955283eabb68c595db06b774cb16bd07b71df4c97f5c
original_signature=sha256:987c742514fd4ad295f7c6f87aa52468f03a778445917d3c332d5b034f7001d1
amd_buildx=sha256:1624a0de2e76358f2fb0e82661f184c498dd4c18cfb61d897010aaf1118fe4c5
arm_buildx=sha256:04fbf0e030d2440ae5894fdae5fca83f117b20e491f2304b392e77bca4f7ee4f
run=48738381212
artifact=16498936147
archive_sha=9380a6fd212ff229508359b46ea20ab37f816a8da866a059a94f3da7b7b03f6c
draft=477835953
prior_latest=476282656
workflow="$repo/.github/workflows/recover-iam-v2.9.1.yaml@refs/heads/main"
notes="$root/docs/releases/$tag.md"
evidence="$work/evidence"
anon="$work/anonymous"
proof="$work/recovery-proof"
issuer=https://token.actions.githubusercontent.com

checksum() {
  printf '%s  %s\n' "$1" "$2" | sha256sum --check --strict --quiet
}

# Report the public endpoint purpose on failure without logging response data.
github_read() {
  local purpose="$1"
  shift
  if ! gh api "$@" 2>/dev/null; then
    printf 'GitHub API read failed: %s\n' "$purpose" >&2
    return 1
  fi
}

require_caller() {
  [[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_REPOSITORY:-}" == "$repo" && "${GITHUB_ACTOR_ID:-}" == 17740199 ]]
  [[ "${GITHUB_EVENT_NAME:-}" == workflow_dispatch && "${GITHUB_RUN_ATTEMPT:-}" == 1 && "${GITHUB_WORKFLOW_REF:-}" == "$workflow" ]]
  [[ "$GITHUB_SHA" == "$GITHUB_WORKFLOW_SHA" &&
        "$(git -C "$root" rev-parse 'HEAD^')" == "$recovery_parent" &&
        "$(git -C "$root" rev-parse HEAD)" == "$GITHUB_SHA" ]]
  # The depth-2 checkout contains the exact previous recovery Main and its
  # raw parent header. Original producer identity is verified separately.
  test "$(git -C "$root" cat-file commit "$recovery_parent" |
    awk '/^$/{header=0} /^parent / && header {print $2} BEGIN {header=1}')" = "$recovery_predecessor"
  github_read "current recovery run" "repos/$repo/actions/runs/$GITHUB_RUN_ID" | jq -e --arg sha "$GITHUB_SHA" '
    .event == "workflow_dispatch" and .head_branch == "main" and .head_sha == $sha and .run_attempt == 1
    and .actor.id == 17740199 and .path == ".github/workflows/recover-iam-v2.9.1.yaml"
  ' >/dev/null
}

require_release_boundary() {
  test "$(oras resolve --registry-config "$anon/config.json" "$image:$tag")" = "$index"
  test "$(oras resolve --registry-config "$anon/config.json" "$image:latest")" = \
    sha256:bf8e923afe00ceb940367bd55bbcd09fb5f94f6c2f0a02b37d6aa0dec90546c2
  test "$(github_read "original source tag" "repos/$repo/git/ref/tags/$tag" --jq .object.sha)" = "$source_sha"
  test "$(github_read "previous public latest release" "repos/$repo/releases/latest" --jq .id)" = "$prior_latest"
  # The independent operator and observer verify the unpublished draft.
  # This read-only integration does not need unpublished release access.
  checksum 99cb656f9b3fead4d3bf6d6568e32be65df6f3410e49e0a10756aedc8a4a0fc8 "$notes"
}

referrers() {
  oras discover --format json --registry-config "$anon/config.json" "$image@$1" |
    jq -ce --arg subject "$1" 'select(.digest == $subject) | [.referrers[].digest] | sort'
}

require_initial_referrers() {
  test "$(referrers "$index")" = "[\"$original_signature\"]"
  test "$(referrers "$amd")" = "[\"$amd_buildx\"]"
  test "$(referrers "$arm")" = "[\"$arm_buildx\"]"
}

verify_input_bytes() {
  checksum "$archive_sha" "$work/original.zip"
  checksum 43569f808d712880173db8c8cae9b6951ca9d82cbaca9d1feaf5ed04435cbf96 "$evidence/SHA256SUMS"
  checksum "${index#sha256:}" "$work/layout/blobs/sha256/${index#sha256:}"
  checksum "${amd#sha256:}" "$work/layout/blobs/sha256/${amd#sha256:}"
  checksum "${arm#sha256:}" "$work/layout/blobs/sha256/${arm#sha256:}"
  test "$(jq -er .index "$evidence/platforms.json")" = "$index"
  test "$(jq -er .payloads.amd64.manifest "$evidence/platforms.json")" = "$amd"
  test "$(jq -er .payloads.arm64.manifest "$evidence/platforms.json")" = "$arm"
  # Recompute the original predicate inputs with the original build context.
  env RELEASE_KIND=release RELEASE_VERSION="$tag" RELEASE_SOURCE_SHA="$source_sha" \
    IMAGE_TAG="$image:$tag" IMAGE_DIGEST="$index" GITHUB_REPOSITORY="$repo" GITHUB_REF=refs/heads/main \
    GITHUB_SHA="$source_sha" GITHUB_WORKFLOW_SHA="$source_sha" GITHUB_EVENT_NAME=push \
    GITHUB_WORKFLOW_REF="$repo/.github/workflows/ci.yaml@refs/heads/main" \
    GITHUB_RUN_ID="$run" GITHUB_RUN_ATTEMPT=1 \
    python3 "$root/scripts/server-publication.py" verify "$work/layout" "$evidence"
  jq -e '.platformPayloadsIdentical == true' "$evidence/reproducibility.json" >/dev/null
  bash "$root/scripts/scan-release-content.sh" "$evidence"
}

cosign_with_config() {
  local config="$1"
  shift
  local oidc=()
  if [[ "$config" != "$anon" ]]; then
    oidc=(--env GITHUB_ACTIONS --env ACTIONS_ID_TOKEN_REQUEST_URL --env ACTIONS_ID_TOKEN_REQUEST_TOKEN)
  fi
  local binary="${COSIGN_RECOVERY_BINARY:?verified replacement signer required}" expected
  [[ "$binary" == /* && -f "$binary" && ! -L "$binary" ]]
  case "$(uname -s)/$(uname -m)" in
    Linux/x86_64) expected=91bc93582bdcb9f1942ee56f2bc779f85f2490edd6ad00c1e4aec333b3a83664 ;;
    Linux/aarch64) expected=c4a8cc171145712f7efea5e49c989950c075c65d588970dd6adeb47d395f1026 ;;
    *) exit 1 ;;
  esac
  checksum "$expected" "$binary"
  timeout -k 5s 120s docker run --rm --pull=never --read-only --cap-drop ALL \
    --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:rw,noexec,nosuid,size=32m,mode=1777 --env HOME=/tmp --env DOCKER_CONFIG=/docker \
    "${oidc[@]}" \
    --entrypoint /ko-app/cosign --mount "type=bind,src=$binary,dst=/ko-app/cosign,readonly" \
    --mount "type=bind,src=$config,dst=/docker,readonly" \
    --mount "type=bind,src=$evidence,dst=/evidence,readonly" \
    --mount "type=bind,src=$proof,dst=/verification" "$cosign_image" "$@"
}

verify_original_signature() {
  cosign_with_config "$anon" verify --certificate-identity "https://github.com/$repo/.github/workflows/ci.yaml@refs/heads/main" \
    --certificate-oidc-issuer "$issuer" --certificate-github-workflow-sha "$source_sha" "$image@$index"
}

# Each SPDX predicate belongs to its platform and independently to the index.
predicates=(
  "$index|slsaprovenance1|https://slsa.dev/provenance/v1|source-provenance.json"
  "$amd|slsaprovenance1|https://slsa.dev/provenance/v1|source-provenance.json"
  "$arm|slsaprovenance1|https://slsa.dev/provenance/v1|source-provenance.json"
  "$index|spdxjson|https://spdx.dev/Document|amd64.spdx.json"
  "$index|spdxjson|https://spdx.dev/Document|arm64.spdx.json"
  "$amd|spdxjson|https://spdx.dev/Document|amd64.spdx.json"
  "$arm|spdxjson|https://spdx.dev/Document|arm64.spdx.json"
)

verify_completion() {
  local caller="${1:?exact recovery caller SHA required}" subject type uri file report old
  [[ "$caller" =~ ^[a-f0-9]{40}$ && "$caller" != "$source_sha" ]]
  local identity=(--certificate-identity "https://github.com/$workflow"
                  --certificate-oidc-issuer "$issuer" --certificate-github-workflow-sha "$caller")
  verify_original_signature > "$proof/original-index.signature.json"
  for subject in "$amd" "$arm"; do
    cosign_with_config "$anon" verify "${identity[@]}" "$image@$subject" > "$proof/${subject#sha256:}.signature.json"
  done
  for predicate in "${predicates[@]}"; do
    IFS='|' read -r subject type uri file <<< "$predicate"
    report="$proof/${subject#sha256:}.$file.verified.json"
    cosign_with_config "$anon" verify-attestation "${identity[@]}" --type "$type" --output json "$image@$subject" > "$report"
    python3 "$root/scripts/server-publication.py" statement "$report" "$subject" "$uri" "$evidence/$file"
  done
  cosign_with_config "$anon" verify-blob "${identity[@]}" --bundle /verification/SHA256SUMS.sigstore.json \
    /evidence/SHA256SUMS > "$proof/checksums-verification.log" 2>&1
  for pair in "$index|$original_signature" "$amd|$amd_buildx" "$arm|$arm_buildx"; do
    IFS='|' read -r subject old <<< "$pair"
    referrers "$subject" | jq -e --arg old "$old" 'select(length == 4 and (unique | length) == 4 and index($old) != null)' \
      > "$proof/${subject#sha256:}.recovery-referrers.json"
  done
  bash "$root/scripts/scan-release-content.sh" "$proof"
}

case "$mode" in
  prepare)
    require_caller
    mkdir "$work"
    mkdir "$anon" "$evidence" "$proof"
    printf '{}\n' > "$anon/config.json"
    require_release_boundary
    require_initial_referrers
    github_read "original producer artifact metadata" "repos/$repo/actions/artifacts/$artifact" | jq -e --arg sha "$source_sha" --arg digest "sha256:$archive_sha" --argjson run "$run" '
      .name == "server-artifact-evidence-release" and (.expired | not) and .digest == $digest
      and .workflow_run.id == $run and .workflow_run.head_sha == $sha
    ' > "$proof/original-artifact.json"
    github_read "original producer archive download" "repos/$repo/actions/artifacts/$artifact/zip" > "$work/original.zip"
    checksum "$archive_sha" "$work/original.zip"
    python3 -m zipfile -e "$work/original.zip" "$evidence"
    oras cp --no-tty --from-registry-config "$anon/config.json" --to-oci-layout \
      "$image@$index" "$work/layout:$tag"
    verify_input_bytes
    ;;
  verify-inputs)
    verify_input_bytes
    ;;
  complete)
    require_caller
    verify_input_bytes
    require_release_boundary
    require_initial_referrers
    timeout -k 5s 120s docker pull --quiet "$cosign_image"
    verify_original_signature > "$proof/original-index.preflight.signature.json"
    # There is no retry at this boundary. A failed or uncertain effect requires fresh reconciliation.
    config="${DOCKER_CONFIG:-$HOME/.docker}"
    for subject in "$amd" "$arm"; do
      cosign_with_config "$config" sign --yes --oidc-provider github-actions "$image@$subject"
    done
    for predicate in "${predicates[@]}"; do
      IFS='|' read -r subject type uri file <<< "$predicate"
      cosign_with_config "$config" attest --yes --oidc-provider github-actions --type "$type" \
        --predicate "/evidence/$file" "$image@$subject"
    done
    cosign_with_config "$config" sign-blob --yes --oidc-provider github-actions \
      --bundle /verification/SHA256SUMS.sigstore.json /evidence/SHA256SUMS
    verify_completion "$GITHUB_WORKFLOW_SHA"
    require_release_boundary
    jq -n --arg source "$source_sha" --arg index "$index" --arg caller "$GITHUB_WORKFLOW_SHA" \
      --argjson producer "$run" --argjson recovery "$GITHUB_RUN_ID" --argjson draft "$draft" \
      '{source:$source,index:$index,originalProducer:$producer,recoveryRun:$recovery,recoveryWorkflowSHA:$caller,draft:$draft}' \
      > "$proof/RECOVERY.json"
    ;;
  verify-completion)
    verify_input_bytes
    verify_completion "${3:?exact recovery workflow SHA required}"
    ;;
  *)
    exit 2
    ;;
esac
