# BOMHort enrichment coverage: results

16 SBOMs, 17457 component rows, 10380 distinct PURLs, 6031 distinct packages.

## Corpus

| SBOM | Format | Generator | Package PURLs |
|---|---|---|---|
| argo-cd_3_3_0_spdx.json | spdx | Tool: bom-v0.7.1, Tool: cncf-automation-sbom-generator, Tool: go-licen | 286 |
| armada_0_20_9_spdx.json | spdx | Tool: bom-v0.7.1, Tool: cncf-automation-sbom-generator, Tool: go-licen | 211 |
| artifact-hub_1_22_0_spdx.json | spdx | Tool: bom-v0.7.1, Tool: cncf-automation-sbom-generator, Tool: go-licen | 362 |
| athenz_1_12_37_spdx.json | spdx | Tool: bom-v0.7.1, Tool: cncf-automation-sbom-generator, Tool: go-licen | 100 |
| backstage_1_50_3_spdx.json | spdx | Tool: bom-v0.7.1, Tool: cncf-automation-sbom-generator, Tool: go-licen | 0 |
| backstage_1_50_4_spdx.json | spdx | Tool: mikebom-0.1.0-alpha.9, Organization: mikebom contributors | 572 |
| cert-manager_1_20_1_spdx.json | spdx | Tool: bom-v0.7.1, Tool: cncf-automation-sbom-generator, Tool: go-licen | 175 |
| cilium_1_19_2_spdx.json | spdx | Tool: bom-v0.7.1, Tool: cncf-automation-sbom-generator, Tool: go-licen | 254 |
| in-toto_2_3_0_spdx.json | spdx | Tool: bom-v0.7.1, Tool: cncf-automation-sbom-generator, Tool: go-licen | 0 |
| keycloak_26_5_7_spdx.json | spdx | Tool: bom-v0.7.1, Tool: cncf-automation-sbom-generator, Tool: go-licen | 0 |
| argoproj_argo-cd.spdx.json | spdx | Tool: protobom-v0.0.0-20261211175634-881d89df422b+dirty, Tool: GitHub. | 1814 |
| backstage_backstage.spdx.json | spdx | Tool: protobom-v0.0.0-20261211175634-881d89df422b+dirty, Tool: GitHub. | 9551 |
| in-toto_in-toto.spdx.json | spdx | Tool: protobom-v0.0.0-20261211175634-881d89df422b+dirty, Tool: GitHub. | 71 |
| keycloak_keycloak.spdx.json | spdx | Tool: protobom-v0.0.0-20261211175634-881d89df422b+dirty, Tool: GitHub. | 1869 |
| kubeflow_pipelines.spdx.json | spdx | Tool: protobom-v0.0.0-20261211175634-881d89df422b+dirty, Tool: GitHub. | 2178 |
| syft_alpine_cdx_1_6.cdx.json | cyclonedx | syft 1.57.2 | 14 |

## Coverage per ecosystem (share of component rows)

| Ecosystem | Rows | Distinct pkgs | Concrete version | deps.dev: package found | deps.dev: SBOM version known | Distance computable | Registry: latest found | Registry = deps.dev latest | endoflife.date matched |
|---|---|---|---|---|---|---|---|---|---|
| npm | 13914 | 4376 | 80% | 100% | 80% | 80% | 100% | 100% | 149 (1%) |
| golang | 2287 | 814 | 87% | 99% | 97% | 86% | 100% | 99% | 17 (1%) |
| maven | 699 | 499 | 43% | 97% | 21% | 41% | 97% | 99% | 6 (1%) |
| pypi | 406 | 247 | 84% | 100% | 79% | 83% | 100% | 94% | 1 (0%) |
| githubactions | 132 | 76 | 57% | n/a | n/a | n/a | n/a | – | 0 (0%) |
| apk | 14 | 14 | 100% | n/a | n/a | n/a | n/a | – | 14 (100%) |
| github | 5 | 5 | 0% | n/a | n/a | n/a | n/a | – | 2 (40%) |

## Why distance is unknown (rows with distance 255)

| Ecosystem | Reasons |
|---|---|
| npm | version-range: 2191, version-missing: 571, deps.dev not-found: 9, version-unparseable: 1 |
| golang | version-pseudo: 291, deps.dev not-found: 24 |
| maven | version-missing: 392, deps.dev not-found: 22 |
| pypi | version-missing: 66, deps.dev not-found: 1 |
| githubactions | no version source for ecosystem: 132 |
| apk | no version source for ecosystem: 14 |
| github | no version source for ecosystem: 5 |

## Version distance where computable

| Ecosystem | 0 current | 1 patch | 2 minor | 3 major | ahead of default |
|---|---|---|---|---|---|
| npm | 42% | 9% | 16% | 33% | 22 |
| golang | 44% | 14% | 40% | 2% | 19 |
| maven | 12% | 10% | 18% | 25% | 102 |
| pypi | 58% | 10% | 19% | 12% | 0 |

## deps.dev: SBOM version missing from the source's version list

207 rows. By version class: ('maven', 'concrete'): 138, ('golang', 'concrete'): 35, ('pypi', 'concrete'): 17, ('npm', 'concrete'): 13, ('golang', 'pseudo'): 4

- `pkg:golang/github.com/evanphx/json-patch@v5.9.11`
- `pkg:golang/github.com/patrickmn/go-cache@v2.1.1-0.20191004192108-46f407853014`
- `pkg:golang/github.com/peterbourgon/diskv@v2.0.1`
- `pkg:golang/github.com/jolestar/go-commons-pool@v2.0.0`
- `pkg:golang/github.com/peterbourgon/diskv@v2.0.1`
- `pkg:golang/github.com/evanphx/json-patch@v4.12.0`
- `pkg:golang/github.com/pierrec/lz4@v2.0.5`
- `pkg:golang/github.com/patrickmn/go-cache@v2.1.0`

Versions flagged deprecated by deps.dev (#529 signal, free with the same call): 114 rows.


## endoflife.date

Product index: 490 products, 985 PURL identifiers.

| Product | Matched via | Rows | Cycles seen | Status |
|---|---|---|---|---|
| react | eol-purl-identifier | 79 | 17, 18, 19, – | no-version: 1, supported: 8, cycle-not-found: 70 |
| express | eol-purl-identifier | 53 | 4, 5, – | no-version: 1, supported: 7, cycle-not-found: 45 |
| gorilla | eol-purl-identifier | 17 | 1 | eol: 17 |
| alpine-linux | extra-mapping | 14 | 3.20 | eol: 14 |
| eslint | eol-purl-identifier | 12 | 10, 8, 9, – | no-version: 1, eol: 5, cycle-not-found: 5, supported: 1 |
| keycloak | eol-purl-identifier | 3 | – | cycle-not-found: 2, no-version: 1 |
| nextjs | eol-purl-identifier | 2 | 16, – | no-version: 1, supported: 1 |
| jquery | eol-purl-identifier | 1 | 4 | supported: 1 |
| argo-cd | eol-purl-identifier | 1 | – | cycle-not-found: 1 |
| nestjs | eol-purl-identifier | 1 | 11 | supported: 1 |
| quarkus-framework | eol-purl-identifier | 1 | 3.40 | supported: 1 |
| hibernate-orm | eol-purl-identifier | 1 | – | no-version: 1 |
| log4j | eol-purl-identifier | 1 | – | no-version: 1 |
| ant | eol-purl-identifier | 1 | 1.10 | supported: 1 |
| numpy | eol-purl-identifier | 1 | 2.5 | supported: 1 |
| tailwind-css | eol-purl-identifier | 1 | 4.3 | supported: 1 |

**Naive name matching would add 331 rows** (50 packages) that the PURL identifiers do not match. Examples:

- `pkg:golang/k8s.io/kubernetes` → would be read as endoflife.date product **kubernetes**
- `pkg:golang/github.com/json-iterator/go` → would be read as endoflife.date product **go**
- `pkg:golang/github.com/grpc-ecosystem/go-grpc-middleware/providers/prometheus` → would be read as endoflife.date product **prometheus**
- `pkg:golang/github.com/google/go-containerregistry/pkg/authn/kubernetes` → would be read as endoflife.date product **kubernetes**
- `pkg:golang/github.com/galeone/tensorflow/tensorflow/go` → would be read as endoflife.date product **go**
- `pkg:golang/github.com/containerd/containerd` → would be read as endoflife.date product **containerd**
- `pkg:golang/contrib.go.opencensus.io/exporter/prometheus` → would be read as endoflife.date product **prometheus**
- `pkg:golang/github.com/lann/ps` → would be read as endoflife.date product **powershell**
- `pkg:golang/github.com/envoyproxy/go-control-plane/envoy` → would be read as endoflife.date product **envoy**
- `pkg:golang/github.com/cncf/xds/go` → would be read as endoflife.date product **go**
- `pkg:npm/%40base-ui-components/react` → would be read as endoflife.date product **react**
- `pkg:npm/%40elastic/elasticsearch` → would be read as endoflife.date product **elasticsearch**

## Source behaviour

| Host | Requests | Cache hits | Status codes | p50 ms | p95 ms |
|---|---|---|---|---|---|
| endoflife.date | 14 | 3 | 200: 14 | 521 | None |
| api.deps.dev | 5930 | 6 | 200: 5885, 404: 45 | 176 | 501 |
| registry.npmjs.org | 4374 | 2 | 200: 4368, 404: 6 | 314 | 1323 |
| repo1.maven.org | 499 | 0 | 200: 481, 404: 18 | 277 | 562 |
| proxy.golang.org | 811 | 3 | 200: 811 | 517 | 820 |
| pypi.org | 247 | 0 | 200: 246, 404: 1 | 315 | 2011 |
