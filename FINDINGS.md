# Findings: enrichment coverage on 16 real SBOMs (run of 14 Dec 2026)

Corpus: 16 SBOMs, **17,457 component rows, 6,031 distinct packages** (npm 4,376 · Go 814 · Maven 499 · PyPI 247).
Raw numbers are in `results/summary.md`, and every row is in `results/components.csv`.

## Table for the proposal (section 2)

| Ecosystem | Rows | deps.dev: latest found | Registry: latest found | Distance computable | endoflife.date matched | Unresolved, and why |
|---|---|---|---|---|---|---|
| npm | 13,914 | 100% | 100% | 80% | 149 rows (1%) | 2,191 version ranges (`^4.17.21`), 571 missing versions, 9 not found |
| Go | 2,287 | 99% | 100% | 86% | 17 rows (gorilla) | 291 pseudo-versions (13%), 24 not found |
| Maven | 699 | 97% | 97% | 41% | 6 rows | 392 missing versions (56%), 22 not found, ~100 first-party `999.0.0-SNAPSHOT` modules |
| PyPI | 406 | 100% | 100% | 83% | 1 row (numpy) | 66 missing versions |
| OS (apk) | 14 | n/a | n/a | n/a | 14/14 via the `distro` qualifier → alpine 3.20, **EOL** | – |
| GitHub Actions | 132 | n/a | n/a | n/a | 0 | no version source for this ecosystem |

## Findings

1. **The source is rarely the problem; the SBOM is.** deps.dev knows 97–100% of packages in every
   ecosystem, and its latest version agrees with the registry for 99–100% (PyPI 94%). But version distance is
   computable for only 41% (Maven) to 86% (Go) of rows, because the SBOM itself carries no usable
   version: npm ranges, missing Maven versions (managed by a parent or BOM), Go pseudo-versions.
   → `unknown` (255) needs a **reason** next to it (`range`, `missing`, `pseudo`, `not-found`);
   otherwise "unknown" looks like a bug.

2. **The generator decides what can be enriched.** The `cncf/sbom` generator (bom + go-licenses)
   lists packages only for Go: Backstage, Keycloak and in-toto SBOMs have **0 packages**, only files.
   Backstage 1.50.4 (mikebom) has 572 npm PURLs, but **571 of them have no version**.
   → Coverage must be reported per SBOM and generator, not only per fleet (#837).

3. **Name matching for EOL is dangerous; PURL identifiers are enough.** endoflife.date ships 985
   PURL identifiers for 490 products. Naive name matching would have added **331 wrong rows (50 packages)**,
   e.g. `k8s.io/kubernetes` (a Go library) read as the Kubernetes product, `json-iterator/go` as the Go
   language, `lann/ps` as PowerShell. EOL matters for runtimes, frameworks and OS (1% of library rows,
   but 100% of the Alpine image). → Use explicit identifiers plus a small mapping file, never fuzzy matching.

4. **EOL data can be wrong, so provenance is required.** endoflife.date marks the whole Gorilla toolkit
   (mux, websocket, csrf …) as EOL. That reflects the 2022 archive, but the projects were revived in 2023 [verify].
   17 rows would show a false EOL. → Each fact needs `source` + `fetched_at`, and operators need a way to override the mapping.

5. **Dedupe makes it cheap.** 17,457 rows → 6,031 packages (2.9×). At 10 req/s per host there was
   **no 429, no 5xx, no timeout** on deps.dev (5,930 calls, p50 176 ms, p95 501 ms) or the registries.
   search.maven.org timed out 3/3 (20 s each) in the smoke run; the static `maven-metadata.xml` on
   repo1 worked (p50 277 ms). → Fetch once per distinct package per refresh, in the daily `cve-refresher` pass.

6. **#529 comes for free.** The same deps.dev response flags 114 rows as deprecated (`isDeprecated`).

7. **Go's major-version blind spot is real.** A newer Go major is a different module path (`…/v2`), so a same-path "latest" hides it. `go_major.py` asked the Go module proxy for the next major paths of all 814 Go modules: **73 (9%) have a newer major path** (35 could not be evaluated). Of the 883 Go rows a same-path check calls current (distance 0), **100 are at least one major behind**; of all 1,939 rows it calls 0–2, 166 (8.6%). Examples: `sigstore/cosign` v1 while v4 exists, `cenkalti/backoff/v4` while v7 exists. (The script checks up to 5 majors ahead, so some gaps may be larger.) Raw: `results/go_major.csv`.
