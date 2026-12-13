#!/usr/bin/env bash
# Re-downloads the SBOM corpus used in FINDINGS.md into sboms/.
# Needs: curl, and gh (logged in) for the GitHub dependency-graph exports.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p sboms/github-depgraph sboms/bomhort-examples

# cncf/sbom public bucket (anonymous read)
B="https://objectstorage.us-sanjose-1.oraclecloud.com/n/axtwf1hkrwcy/b/cncf-project-sboms/o"
for k in \
  argo-cd/3.3.0/argo-cd_3_3_0_spdx.json \
  armada/0.20.9/armada_0_20_9_spdx.json \
  artifact-hub/1.22.0/artifact-hub_1_22_0_spdx.json \
  athenz/1.12.37/athenz_1_12_37_spdx.json \
  backstage/1.50.3/backstage_1_50_3_spdx.json \
  backstage/1.50.4/backstage_1_50_4_spdx.json \
  cert-manager/1.20.1/cert-manager_1_20_1_spdx.json \
  cilium/1.19.2/cilium_1_19_2_spdx.json \
  in-toto/2.3.0/in-toto_2_3_0_spdx.json \
  keycloak/26.5.7/keycloak_26_5_7_spdx.json; do
  curl -fsS -o "sboms/$(basename "$k")" "$B/$k"
done

# GitHub dependency-graph SPDX exports (change over time: results will drift)
for r in backstage/backstage in-toto/in-toto keycloak/keycloak argoproj/argo-cd kubeflow/pipelines; do
  gh api "repos/$r/dependency-graph/sbom" --jq .sbom > "sboms/github-depgraph/$(echo "$r" | tr / _).spdx.json"
done

# BOMHort's own Alpine fixture
curl -fsS -o sboms/bomhort-examples/syft_alpine_cdx_1_6.cdx.json \
  https://raw.githubusercontent.com/seebom-labs/BOMHort/HEAD/backend/internal/sbom/testdata/syft_alpine_cdx_1_6.cdx.json

echo "corpus ready in sboms/"
