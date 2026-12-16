#!/usr/bin/env bash
# Check the live Gateway Pod against the identity approved by Vault.
set -euo pipefail
if [[ $# != 5 ]]; then
  echo "usage: $0 CONTEXT NAMESPACE POD EXPECTED_SA EXPECTED_AUDIENCE" >&2
  exit 2
fi
kubectl --context "$1" --request-timeout=10s -n "$2" get pod "$3" -o json |
  jq -e --arg sa "$4" --arg aud "$5" '
    . as $pod |
    [.spec.volumes[]? | select(.name == "credential-bridge-vault-token")
      | .projected.sources[]?.serviceAccountToken | select(.path == "token")] as $tokens |
    [.spec.initContainers[]?, .spec.containers[]?]
      | map(select(.name == "credential-bridge")) as $bridge |
    if $pod.spec.serviceAccountName != $sa then error("unexpected Pod service account")
    elif ($tokens | length) != 1 or $tokens[0].audience != $aud then error("check projected token path and audience")
    elif ($bridge | length) != 1 or
      (any($bridge[0].volumeMounts[]?;
        .name == "credential-bridge-vault-token" and
        .mountPath == "/var/run/secrets/credential-bridge" and
        .readOnly == true and .subPath == null and .subPathExpr == null) | not)
      then error("check OCB token volume mount")
    elif (any($pod.status.conditions[]?; .type == "Ready" and .status == "True") | not)
      then error("Pod is not Ready")
    else {pod:$pod.metadata.name, namespace:$pod.metadata.namespace, sa:$sa, audience:$aud, ready:true}
    end'
