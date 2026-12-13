#!/usr/bin/env python3
"""BOMHort enrichment coverage research.

Measures, on real SBOMs, how many components the candidate enrichment sources
can answer for:
  * deps.dev         - latest version + is the SBOM's version known (#509)
  * registries       - npm / PyPI / Go proxy / Maven Central latest version (#509 fallback)
  * endoflife.date   - product + release cycle + EOL status (#510)

Rules the tool follows (the same ones proposed for BOMHort):
  * never guess: anything not answerable gets an explicit reason
  * only definite answers (200 / 404) are cached; 429, 5xx and timeouts are
    reported as "not evaluated" and retried next run (#481)
  * deduplicate by package before calling any API; rate limit per host
  * no third-party dependencies (stdlib only)

Usage:
  python coverage.py sboms/*.json sboms/*/*.json --out results
  python coverage.py ... --no-registry      # deps.dev + endoflife.date only
"""
import argparse, collections, concurrent.futures as cf, csv, hashlib, json, os, re
import statistics, sys, threading, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
UA = "bomhort-coverage-research/0.1 (research script)"

# ---------------------------------------------------------------- HTTP layer

class Http:
    """GET with per-host rate limit, on-disk cache for definite answers only,
    and per-host statistics (status counts, latency)."""

    def __init__(self, cache_dir, rps_per_host=10.0, timeout=20, retries=2):
        self.cache_dir = Path(cache_dir); self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.min_gap = 1.0 / rps_per_host
        self.timeout, self.retries = timeout, retries
        self.next_slot = collections.defaultdict(float)
        self.lock = threading.Lock()
        self.stats = collections.defaultdict(lambda: {"status": collections.Counter(), "latency_ms": [], "cache_hits": 0})

    def _wait_turn(self, host):
        with self.lock:
            now = time.monotonic()
            slot = max(now, self.next_slot[host])
            self.next_slot[host] = slot + self.min_gap
        if slot > now:
            time.sleep(slot - now)

    def get(self, url, headers=None):
        """Returns (status, body_text_or_None, reason). status is int or a
        string for transport errors ('timeout', 'error')."""
        host = urllib.parse.urlsplit(url).netloc
        key = hashlib.sha1((url + json.dumps(headers or {}, sort_keys=True)).encode()).hexdigest()
        cpath = self.cache_dir / f"{key}.json"
        if cpath.exists():
            c = json.loads(cpath.read_text(encoding="utf-8"))
            with self.lock: self.stats[host]["cache_hits"] += 1
            return c["status"], c["body"], "cached"
        status, body, reason = None, None, ""
        for attempt in range(self.retries + 1):
            self._wait_turn(host)
            t0 = time.monotonic()
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    status, body = r.status, r.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                status = e.code
                body = None
                if e.code == 429:
                    reason = "rate-limited (429)"
            except TimeoutError:
                status, reason = "timeout", "timeout"
            except Exception as e:  # DNS, reset, TLS ...
                status, reason = "error", f"transport error: {type(e).__name__}"
            dt = (time.monotonic() - t0) * 1000
            with self.lock:
                self.stats[host]["status"][str(status)] += 1
                self.stats[host]["latency_ms"].append(dt)
            transient = status in ("timeout", "error") or (isinstance(status, int) and (status == 429 or status >= 500))
            if not transient:
                break
            time.sleep(1.5 * (attempt + 1))
        if status in (200, 404, 410):  # definite answers only (#481)
            cpath.write_text(json.dumps({"url": url, "status": status, "body": body,
                                         "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}),
                             encoding="utf-8")
        elif not reason:
            reason = f"transient HTTP {status}"
        return status, body, reason

# ---------------------------------------------------------------- PURL + SBOM

def parse_purl(p):
    """Minimal PURL parser: returns dict(type, namespace, name, version, qualifiers)."""
    if not p.startswith("pkg:"):
        return None
    rest = p[4:].split("#", 1)[0]
    rest, _, q = rest.partition("?")
    ptype, _, path = rest.partition("/")
    path = path.strip("/")
    version = None
    at = path.rfind("@")
    if at != -1 and at > path.rfind("/"):
        path, version = path[:at], urllib.parse.unquote(path[at + 1:])
    segs = [urllib.parse.unquote(s) for s in path.split("/") if s]
    if not segs:
        return None
    quals = dict(urllib.parse.parse_qsl(q)) if q else {}
    return {"type": ptype.lower(), "namespace": "/".join(segs[:-1]), "name": segs[-1],
            "version": version, "qualifiers": quals}


def load_sbom(path):
    """Returns (generator, [purl strings]). Supports SPDX 2.x JSON and CycloneDX JSON."""
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    purls = []
    if "spdxVersion" in d:
        gen = ", ".join(d.get("creationInfo", {}).get("creators", []))
        root = set(d.get("documentDescribes", []))
        for pkg in d.get("packages", []):
            if pkg.get("SPDXID") in root:
                continue
            refs = [r["referenceLocator"] for r in pkg.get("externalRefs", []) if r.get("referenceType") == "purl"]
            if refs:
                purls.append(refs[0])
        kind = "spdx"
    elif d.get("bomFormat") == "CycloneDX":
        tools = d.get("metadata", {}).get("tools", [])
        if isinstance(tools, dict):
            tools = tools.get("components", [])
        gen = ", ".join(f"{t.get('name','?')} {t.get('version','')}".strip() for t in tools)
        stack = list(d.get("components", []))
        while stack:
            c = stack.pop()
            if c.get("purl"):
                purls.append(c["purl"])
            stack.extend(c.get("components", []))
        kind = "cyclonedx"
    else:
        raise ValueError(f"{path}: not SPDX 2.x or CycloneDX JSON")
    return kind, gen, purls

# ---------------------------------------------------------------- versions

PSEUDO = re.compile(r"-(?:[0-9A-Za-z.-]*\.)?\d{14}-[0-9a-f]{12}$")
RANGE_CHARS = re.compile(r"[\^~<>=*|\s]|(^|\.)[xX](\.|$)")
NUMS = re.compile(r"^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?")


def version_class(ptype, v):
    if v is None or v == "":
        return "missing"
    if RANGE_CHARS.search(v):
        return "range"
    if ptype == "golang" and PSEUDO.search(v.replace("+incompatible", "")):
        return "pseudo"
    if not NUMS.match(v):
        return "unparseable"
    return "concrete"


def numeric(v):
    m = NUMS.match(v or "")
    return tuple(int(x or 0) for x in m.groups()) if m else None


def distance(cur, latest):
    """BOMHort #509 encoding: 0 current, 1 patch, 2 minor, 3 major, 255 unknown.
    Returns (code, note)."""
    if cur == latest:
        return 0, ""
    a, b = numeric(cur), numeric(latest)
    if a is None or b is None:
        return 255, "unparseable"
    if a > b:
        return 0, "ahead-of-default"
    if a[0] != b[0]:
        return 3, ""
    if a[1] != b[1]:
        return 2, ""
    if a[2] != b[2]:
        return 1, ""
    return 1, "prerelease-or-qualifier"

# ---------------------------------------------------------------- sources

DEPSDEV_SYSTEM = {"golang": "go", "npm": "npm", "pypi": "pypi", "maven": "maven",
                  "cargo": "cargo", "nuget": "nuget", "gem": "rubygems"}


def pkg_name(pp):
    t, ns, n = pp["type"], pp["namespace"], pp["name"]
    if t == "maven":
        return f"{ns}:{n}"
    if t == "pypi":
        return re.sub(r"[-_.]+", "-", n).lower()
    return f"{ns}/{n}" if ns else n


def depsdev_lookup(http, system, name):
    url = f"https://api.deps.dev/v3/systems/{system}/packages/{urllib.parse.quote(name, safe='')}"
    st, body, reason = http.get(url)
    if st == 200:
        d = json.loads(body)
        vs = d.get("versions", [])
        default = next((v["versionKey"]["version"] for v in vs if v.get("isDefault")), None)
        return {"status": "found" if default else "found-no-default", "latest": default,
                "versions": {v["versionKey"]["version"] for v in vs},
                "deprecated": {v["versionKey"]["version"] for v in vs if v.get("isDeprecated")}}
    if st == 404:
        return {"status": "not-found"}
    return {"status": "not-evaluated", "reason": reason}


def go_escape(mod):
    return "".join("!" + c.lower() if c.isupper() else c for c in mod)


def registry_lookup(http, ptype, name):
    if ptype == "npm":
        url = "https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@")
        st, body, reason = http.get(url, {"Accept": "application/vnd.npm.install-v1+json"})
        latest = (json.loads(body).get("dist-tags", {}) or {}).get("latest") if st == 200 else None
    elif ptype == "pypi":
        st, body, reason = http.get(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
        latest = json.loads(body)["info"]["version"] if st == 200 else None
    elif ptype == "golang":
        st, body, reason = http.get(f"https://proxy.golang.org/{go_escape(name)}/@latest")
        latest = json.loads(body).get("Version") if st == 200 else None
    elif ptype == "maven":
        # search.maven.org timed out 3/3 in the smoke run (20 s each), so read
        # the static maven-metadata.xml from Maven Central instead.
        g, _, a = name.partition(":")
        st, body, reason = http.get(f"https://repo1.maven.org/maven2/{g.replace('.', '/')}/{a}/maven-metadata.xml")
        m = re.search(r"<release>([^<]+)</release>", body or "") or re.search(r"<latest>([^<]+)</latest>", body or "")
        latest = m.group(1) if m else None
    else:
        return {"status": "n/a"}
    if latest:
        return {"status": "found", "latest": latest}
    if st in (404, 410):
        return {"status": "not-found"}
    if st == 200:
        return {"status": "found-no-latest"}
    return {"status": "not-evaluated", "reason": reason}

# ---------------------------------------------------------------- endoflife.date

class Eol:
    def __init__(self, http, extra_rules):
        self.http = http
        st, body, reason = http.get("https://endoflife.date/api/v1/products/full")
        if st != 200:
            raise SystemExit(f"endoflife.date product list unavailable: {st} {reason}")
        self.products = json.loads(body)["result"]
        self.by_purl, self.by_name = {}, {}
        for p in self.products:
            for i in p.get("identifiers", []):
                if i["type"] == "purl":
                    pp = parse_purl(i["id"])
                    if pp:
                        self.by_purl[(pp["type"], pp["namespace"].lower(), pp["name"].lower())] = p["name"]
            for n in [p["name"], *p.get("aliases", [])]:
                self.by_name[n.lower()] = p["name"]
        self.rules = extra_rules
        self.details = {}
        self.lock = threading.Lock()

    def releases(self, product):
        with self.lock:
            if product in self.details:
                return self.details[product]
        st, body, reason = self.http.get(f"https://endoflife.date/api/v1/products/{product}")
        rel = json.loads(body)["result"]["releases"] if st == 200 else None
        with self.lock:
            self.details[product] = rel
        return rel

    def match(self, pp):
        """Returns (product, via, cycle_source_string)."""
        key = (pp["type"], pp["namespace"].lower(), pp["name"].lower())
        if key in self.by_purl:
            return self.by_purl[key], "eol-purl-identifier", pp["version"]
        for r in self.rules:
            if r["type"] != pp["type"]:
                continue
            if "name" in r and r["name"] != pp["name"]:
                continue
            if "qualifier" in r:
                q = pp["qualifiers"].get(r["qualifier"], "")
                if not q.startswith(r["qualifier_prefix"]):
                    continue
                return r["product"], "extra-mapping", q[len(r["qualifier_prefix"]):]
            v = (pp["version"] or "").removeprefix("go")
            return r["product"], "extra-mapping", v
        return None, None, None

    def naive_name_hit(self, pp):
        return self.by_name.get(pp["name"].lower())

    def cycle(self, product, version):
        rel = self.releases(product)
        if rel is None:
            return None, "not-evaluated", "product details unavailable"
        if not version:
            return None, "no-version", ""
        v = version.lstrip("vV")
        best = None
        for r in rel:  # longest release-name prefix of the version wins: 3.20 over 3
            n = r["name"]
            if v == n or v.startswith(n + ".") or v.startswith(n + "-"):
                if best is None or len(n) > len(best["name"]):
                    best = r
        if best is None:
            return None, "cycle-not-found", ""
        return best["name"], ("eol" if best.get("isEol") else "supported"), best.get("eolFrom") or ""

# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sboms", nargs="+")
    ap.add_argument("--out", default=str(HERE / "results"))
    ap.add_argument("--cache", default=str(HERE / "cache"))
    ap.add_argument("--no-registry", action="store_true")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--rps", type=float, default=10.0, help="requests per second per host")
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    http = Http(a.cache, rps_per_host=a.rps)
    extra = json.loads((HERE / "eol-extra-mapping.json").read_text(encoding="utf-8"))["rules"]
    eol = Eol(http, extra)

    rows, sbom_meta = [], []
    for f in a.sboms:
        kind, gen, purls = load_sbom(f)
        sbom_meta.append({"sbom": Path(f).name, "format": kind, "generator": gen, "purls": len(purls)})
        for u in purls:
            pp = parse_purl(u)
            if pp:
                rows.append({"sbom": Path(f).name, "purl": u, "pp": pp})
    print(f"{len(sbom_meta)} SBOMs, {len(rows)} component rows", file=sys.stderr)

    # ---- dedupe, then query each distinct package once per source
    distinct = {(r["pp"]["type"], pkg_name(r["pp"])) for r in rows}
    dd_jobs = [(t, n) for t, n in distinct if t in DEPSDEV_SYSTEM]
    rg_jobs = [] if a.no_registry else [(t, n) for t, n in distinct if t in ("npm", "pypi", "golang", "maven")]
    print(f"{len(distinct)} distinct packages; deps.dev {len(dd_jobs)}, registries {len(rg_jobs)}", file=sys.stderr)

    dd, rg = {}, {}
    def run(jobs, fn, store, label):
        t0 = time.time()
        with cf.ThreadPoolExecutor(a.workers) as ex:
            futs = {ex.submit(fn, *j): j for j in jobs}
            for i, fu in enumerate(cf.as_completed(futs), 1):
                store[futs[fu]] = fu.result()
                if i % 250 == 0:
                    print(f"  {label}: {i}/{len(jobs)}", file=sys.stderr)
        print(f"  {label}: done in {time.time()-t0:.0f}s", file=sys.stderr)
    run(dd_jobs, lambda t, n: depsdev_lookup(http, DEPSDEV_SYSTEM[t], n), dd, "deps.dev")
    if rg_jobs:
        run(rg_jobs, lambda t, n: registry_lookup(http, t, n), rg, "registries")

    # ---- per-component evaluation
    out_rows = []
    for r in rows:
        pp, t = r["pp"], r["pp"]["type"]
        key = (t, pkg_name(pp))
        vc = version_class(t, pp["version"])
        d = dd.get(key, {"status": "n/a"})
        g = rg.get(key, {"status": "n/a"})
        dist, dist_note = 255, ""
        if d.get("latest") is None:
            dist_note = "no-latest"
        elif vc != "concrete":
            dist_note = f"version-{vc}"
        else:
            dist, dist_note = distance(pp["version"], d["latest"])
        in_src = ""
        if d["status"] == "found" and vc in ("concrete", "pseudo"):
            in_src = "yes" if pp["version"] in d["versions"] else "no"
        prod, via, cyc_src = eol.match(pp)
        cycle = estat = eol_from = ""
        if prod:
            cycle, estat, eol_from = eol.cycle(prod, cyc_src)
        naive = eol.naive_name_hit(pp)
        out_rows.append({
            "sbom": r["sbom"], "ecosystem": t, "purl": r["purl"], "version_class": vc,
            "depsdev": d["status"], "depsdev_reason": d.get("reason", ""), "depsdev_latest": d.get("latest") or "",
            "version_in_depsdev": in_src,
            "deprecated_in_depsdev": "yes" if pp["version"] in d.get("deprecated", ()) else "",
            "distance": dist, "distance_note": dist_note,
            "registry": g["status"], "registry_latest": g.get("latest") or "",
            "registry_agrees": ("yes" if g.get("latest") == d.get("latest") else "no") if g.get("latest") and d.get("latest") else "",
            "eol_product": prod or "", "eol_via": via or "", "eol_cycle": cycle or "", "eol_status": estat or "",
            "eol_from": eol_from or "", "naive_name_match": naive or "",
        })

    with open(out / "components.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out_rows[0].keys()))
        w.writeheader(); w.writerows(out_rows)

    http_stats = {h: {"requests": sum(s["status"].values()), "cache_hits": s["cache_hits"],
                      "status": dict(s["status"]),
                      "p50_ms": round(statistics.median(s["latency_ms"])) if s["latency_ms"] else None,
                      "p95_ms": round(statistics.quantiles(s["latency_ms"], n=20)[-1]) if len(s["latency_ms"]) > 20 else None}
                  for h, s in http.stats.items()}
    json.dump({"sboms": sbom_meta, "http": http_stats,
               "eol_index": {"products": len(eol.products), "purl_identifiers": len(eol.by_purl)}},
              open(out / "run.json", "w", encoding="utf-8"), indent=2)
    print(f"wrote {out/'components.csv'} ({len(out_rows)} rows) and {out/'run.json'}", file=sys.stderr)


if __name__ == "__main__":
    main()
