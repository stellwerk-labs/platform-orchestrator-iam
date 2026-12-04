#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=scripts/publication-tools.sh
source "$(dirname "${BASH_SOURCE[0]}")/publication-tools.sh"
mode="${1:?sign or verify required}"
directory="${2:?reservation artifact directory required}"
mount="type=bind,src=$directory,dst=/receipt"
flags=()
case "$mode" in
  sign)
    flags=(--env GITHUB_ACTIONS --env ACTIONS_ID_TOKEN_REQUEST_URL --env ACTIONS_ID_TOKEN_REQUEST_TOKEN)
    args=(sign-blob --yes --oidc-provider github-actions --bundle /receipt/reservation.sigstore.json)
    ;;
  verify)
    mount+=,readonly
    args=(verify-blob --bundle /receipt/reservation.sigstore.json
      --certificate-identity "https://github.com/$GITHUB_WORKFLOW_REF"
      --certificate-oidc-issuer https://token.actions.githubusercontent.com
      --certificate-github-workflow-repository "$GITHUB_REPOSITORY"
      --certificate-github-workflow-sha "$GITHUB_WORKFLOW_SHA"
      --certificate-github-workflow-trigger workflow_dispatch)
    ;;
  *) exit 2 ;;
esac
timeout -k 5s 120s docker run --rm --pull=never --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  --tmpfs /tmp:rw,noexec,nosuid,size=32m,mode=1777 --env HOME=/tmp \
  "${flags[@]}" --mount "$mount" "$cosign_image" "${args[@]}" /receipt/reservation.json >/dev/null
