#!/usr/bin/env python3
"""Turns results/components.csv + results/run.json into results/summary.md."""
import collections, csv, json, sys
from pathlib import Path

res = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent / "results")
rows = list(csv.DictReader(open(res / "components.csv", encoding="utf-8")))
run = json.load(open(res / "run.json", encoding="utf-8"))

def pct(n, d):
    return f"{100*n/d:.0f}%" if d else "–"

eco_order = [e for e, _ in collections.Counter(r["ecosystem"] for r in rows).most_common()]
by = collections.defaultdict(list)
for r in rows:
    by[r["ecosystem"]].append(r)

L = []
L.append("# BOMHort enrichment coverage: results\n")
L.append(f"{len(run['sboms'])} SBOMs, {len(rows)} component rows, "
         f"{len({r['purl'] for r in rows})} distinct PURLs, "
         f"{len({(r['ecosystem'], r['purl'].split('@')[0].split('?')[0]) for r in rows})} distinct packages.\n")

L.append("## Corpus\n")
L.append("| SBOM | Format | Generator | Package PURLs |\n|---|---|---|---|")
for s in run["sboms"]:
    L.append(f"| {s['sbom']} | {s['format']} | {s['generator'][:70]} | {s['purls']} |")

L.append("\n## Coverage per ecosystem (share of component rows)\n")
L.append("| Ecosystem | Rows | Distinct pkgs | Concrete version | deps.dev: package found | deps.dev: SBOM version known | Distance computable | Registry: latest found | Registry = deps.dev latest | endoflife.date matched |")
L.append("|---|---|---|---|---|---|---|---|---|---|")
for e in eco_order:
    R = by[e]; n = len(R)
    dd_app = e in ("golang", "npm", "pypi", "maven", "cargo", "nuget", "gem")
    found = sum(r["depsdev"] == "found" for r in R)
    known = sum(r["version_in_depsdev"] == "yes" for r in R)
    comp = sum(r["distance"] != "255" for r in R)
    rg_app = any(r["registry"] != "n/a" for r in R)
    rf = sum(r["registry"] == "found" for r in R)
    agree = [r for r in R if r["registry_agrees"]]
    eolm = sum(bool(r["eol_product"]) for r in R)
    L.append(f"| {e} | {n} | {len({r['purl'].split('@')[0].split('?')[0] for r in R})} | "
             f"{pct(sum(r['version_class']=='concrete' for r in R), n)} | "
             f"{pct(found, n) if dd_app else 'n/a'} | {pct(known, n) if dd_app else 'n/a'} | "
             f"{pct(comp, n) if dd_app else 'n/a'} | {pct(rf, n) if rg_app else 'n/a'} | "
             f"{pct(sum(r['registry_agrees']=='yes' for r in agree), len(agree)) if agree else '–'} | "
             f"{eolm} ({pct(eolm, n)}) |")

L.append("\n## Why distance is unknown (rows with distance 255)\n")
L.append("| Ecosystem | Reasons |\n|---|---|")
for e in eco_order:
    c = collections.Counter(("no version source for ecosystem" if r["depsdev"] == "n/a" else
                             f"deps.dev {r['depsdev']}" if r["distance_note"] == "no-latest" else r["distance_note"])
                            for r in by[e] if r["distance"] == "255")
    if c:
        L.append(f"| {e} | " + ", ".join(f"{k}: {v}" for k, v in c.most_common()) + " |")

L.append("\n## Version distance where computable\n")
L.append("| Ecosystem | 0 current | 1 patch | 2 minor | 3 major | ahead of default |\n|---|---|---|---|---|---|")
for e in eco_order:
    C = [r for r in by[e] if r["distance"] != "255"]
    if not C:
        continue
    c = collections.Counter(r["distance"] for r in C)
    ahead = sum(r["distance_note"] == "ahead-of-default" for r in C)
    L.append(f"| {e} | {pct(c['0']-ahead, len(C))} | {pct(c['1'], len(C))} | {pct(c['2'], len(C))} | {pct(c['3'], len(C))} | {ahead} |")

L.append("\n## deps.dev: SBOM version missing from the source's version list\n")
miss = [r for r in rows if r["version_in_depsdev"] == "no"]
L.append(f"{len(miss)} rows. By version class: " +
         ", ".join(f"{k}: {v}" for k, v in collections.Counter((r['ecosystem'], r['version_class']) for r in miss).most_common()) + "\n")
for r in miss[:8]:
    L.append(f"- `{r['purl'][:110]}`")
dep = [r for r in rows if r["deprecated_in_depsdev"] == "yes"]
L.append(f"\nVersions flagged deprecated by deps.dev (#529 signal, free with the same call): {len(dep)} rows.\n")

L.append("\n## endoflife.date\n")
L.append(f"Product index: {run['eol_index']['products']} products, {run['eol_index']['purl_identifiers']} PURL identifiers.\n")
m = [r for r in rows if r["eol_product"]]
L.append("| Product | Matched via | Rows | Cycles seen | Status |\n|---|---|---|---|---|")
g = collections.defaultdict(list)
for r in m:
    g[(r["eol_product"], r["eol_via"])].append(r)
for (p, via), R in sorted(g.items(), key=lambda x: -len(x[1])):
    L.append(f"| {p} | {via} | {len(R)} | {', '.join(sorted({r['eol_cycle'] or '–' for r in R}))[:60]} | "
             f"{', '.join(f'{k}: {v}' for k, v in collections.Counter(r['eol_status'] for r in R).items())} |")
naive = [r for r in rows if r["naive_name_match"] and r["naive_name_match"] != r["eol_product"]]
L.append(f"\n**Naive name matching would add {len(naive)} rows** "
         f"({len({(r['ecosystem'], r['purl'].split('@')[0]) for r in naive})} packages) that the PURL identifiers do not match. Examples:\n")
seen = set()
for r in naive:
    k = r["purl"].split("@")[0]
    if k in seen:
        continue
    seen.add(k)
    L.append(f"- `{k}` → would be read as endoflife.date product **{r['naive_name_match']}**")
    if len(seen) >= 12:
        break

L.append("\n## Source behaviour\n")
L.append("| Host | Requests | Cache hits | Status codes | p50 ms | p95 ms |\n|---|---|---|---|---|---|")
for h, s in run["http"].items():
    L.append(f"| {h} | {s['requests']} | {s['cache_hits']} | {', '.join(f'{k}: {v}' for k, v in s['status'].items())} | {s['p50_ms']} | {s['p95_ms']} |")

(res / "summary.md").write_text("\n".join(L) + "\n", encoding="utf-8")
print(f"wrote {res/'summary.md'}")
