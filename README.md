# bomhort-coverage: how much can enrichment sources actually answer?

Research for the BOMHort Dependency Intelligence mentorship (weeks 1–2 deliverable,
done before applying). It measures, on real SBOMs, how many components each
candidate source can answer for, and **why** the rest cannot be answered.

| Signal | Source(s) measured |
|---|---|
| #509 latest version + version distance | deps.dev v3, plus registries as fallback: npm, PyPI, Go module proxy, Maven Central |
| #510 end-of-life | endoflife.date v1, matched through its own PURL identifiers plus a small explicit mapping file |
| #529 deprecated / yanked | deps.dev `isDeprecated` (comes free with the #509 call) |

## Rules the tool follows (the same rules I propose for BOMHort)

- **Never guess.** Every component that gets no answer has an explicit reason:
  pseudo-version, version range, missing version, package not found, no source for that ecosystem, or transient error.
- **Cache only definite answers** (200 / 404 / 410). 429, 5xx and timeouts are *not evaluated*
  and retried next run. This is the bug #481 describes in `registry_license_cache`.
- **Dedupe first.** Each distinct package is looked up once per source, not once per SBOM row.
- **Rate limit per host** (default 10 req/s), with bounded retries and backoff.
- **No fuzzy name matching for EOL.** The tool uses endoflife.date's PURL identifiers and
  `eol-extra-mapping.json`. It also counts what naive name matching *would* have matched, to show the false-positive risk.
- **stdlib only**, matching BOMHort's "no new dependency" constraint.

## Corpus

- `sboms/*.json`: CNCF project SBOMs from the public `cncf/sbom` buckets
  (`cncf-project-sboms` on Oracle Object Storage, anonymous read).
- `sboms/github-depgraph/`: GitHub dependency-graph SPDX exports for repos whose
  CNCF SBOM has no package list (Backstage, in-toto, Keycloak) plus Argo CD and Kubeflow Pipelines.
- `sboms/bomhort-examples/syft_alpine_cdx_1_6.cdx.json`: BOMHort's own Alpine test fixture (apk + distro).

## Run

```
./fetch-corpus.sh          # downloads the SBOMs (~93 MB, not committed)
python coverage.py sboms/*.json sboms/github-depgraph/*.json sboms/bomhort-examples/syft_alpine_cdx_1_6.cdx.json --workers 16 --rps 10
python report.py
```

Outputs: `results/components.csv` (one row per component), `results/run.json`
(corpus + per-host HTTP stats), `results/summary.md` (tables). See [FINDINGS.md](FINDINGS.md).

The GitHub dependency-graph exports change as those repos change, so a re-run will drift slightly from the committed results. HTTP answers are cached in `cache/` (not committed).

License: Apache-2.0.
