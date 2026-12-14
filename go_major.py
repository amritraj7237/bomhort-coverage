#!/usr/bin/env python3
"""Go major-version blind spot.

In Go a new major version is a different module path (example.com/m/v2), so
the default version of example.com/m never reveals that v2 exists. A distance
computed against the same path says "current" for a package that is a whole
major behind. This script measures how often that happens in the corpus.

For every Go module in results/components.csv it asks the Go module proxy
whether the next major path (/vN+1, or gopkg.in/x.vN+1) has a release, and
keeps asking for the following major until one does not exist.

Usage: python go_major.py            (reads results/components.csv)
Output: results/go_major.csv and a summary on stdout.
"""
import collections, csv, json, re, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from coverage import Http, go_escape, parse_purl  # noqa: E402

HERE = Path(__file__).resolve().parent
GOPKG = re.compile(r"^(gopkg\.in/.+?\.v)(\d+)$")
MAJOR_SUFFIX = re.compile(r"^(.+)/v(\d+)$")


def module_major(mod, version):
    """Returns (base, major, style) for a module path and its version."""
    m = GOPKG.match(mod)
    if m:
        return m.group(1), int(m.group(2)), "gopkg"
    m = MAJOR_SUFFIX.match(mod)
    if m and int(m.group(2)) >= 2:
        return m.group(1), int(m.group(2)), "suffix"
    vm = re.match(r"^v(\d+)\.", version or "")
    if vm and "+incompatible" in version and int(vm.group(1)) >= 2:
        return mod, int(vm.group(1)), "incompatible"
    return mod, 1, "suffix"


def path_for(base, major, style):
    if style == "gopkg":
        return f"{base}{major}"
    return f"{base}/v{major}"


def mod_of(purl):
    pp = parse_purl(purl)
    return f"{pp['namespace']}/{pp['name']}" if pp["namespace"] else pp["name"]


def main():
    http = Http(HERE / "cache", rps_per_host=10)
    rows = [r for r in csv.DictReader(open(HERE / "results" / "components.csv", encoding="utf-8"))
            if r["ecosystem"] == "golang"]
    mods = {}
    for r in rows:
        mods.setdefault(mod_of(r["purl"]), parse_purl(r["purl"])["version"] or "")

    newest = {}
    for i, (mod, ver) in enumerate(sorted(mods.items()), 1):
        base, major, style = module_major(mod, ver)
        if style == "incompatible":  # v2+ without go.mod lives under the bare path
            style = "suffix"
        top, reason = major, ""
        for nxt in range(major + 1, major + 6):
            st, body, why = http.get(f"https://proxy.golang.org/{go_escape(path_for(base, nxt, style))}/@latest")
            if st == 200:
                top = nxt
                continue
            if st not in (404, 410):
                reason = f"not evaluated: {why or st}"
            break
        newest[mod] = (major, top, reason)
        if i % 200 == 0:
            print(f"  {i}/{len(mods)}", file=sys.stderr)

    out = HERE / "results" / "go_major.csv"
    with open(out, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["module", "sbom_version", "major_in_use", "newest_major", "majors_behind", "note"])
        for mod, (major, top, reason) in sorted(newest.items()):
            w.writerow([mod, mods[mod], major, top, top - major, reason])

    # Join with the distance the same-path comparison gave (#509 encoding).
    hidden = collections.Counter()
    hidden_rows = 0
    looked_ok = [r for r in rows if r["distance"] in ("0", "1", "2")]
    for r in looked_ok:
        mod = mod_of(r["purl"])
        major, top, _ = newest[mod]
        if top > major:
            hidden_rows += 1
            hidden[mod] += 1
    behind_mods = [m for m, (a, b, _) in newest.items() if b > a]
    not_eval = [m for m, (_, _, why) in newest.items() if why]
    print(f"Go modules: {len(newest)}; a newer major path exists for {len(behind_mods)} "
          f"({100*len(behind_mods)/len(newest):.1f}%); not evaluated: {len(not_eval)}")
    print(f"Go component rows that same-path distance calls current/patch/minor (0-2): {len(looked_ok)}; "
          f"of these, {hidden_rows} ({100*hidden_rows/max(1,len(looked_ok)):.1f}%) are really >= 1 major behind")
    dist0 = [r for r in looked_ok if r["distance"] == "0"]
    hid0 = sum(1 for r in dist0 if newest[mod_of(r["purl"])][1] > newest[mod_of(r["purl"])][0])
    print(f"Rows reported as distance 0 (current): {len(dist0)}; of these, {hid0} have a newer major")
    for mod in sorted(behind_mods, key=lambda m: -(newest[m][1] - newest[m][0]))[:12]:
        a, b, _ = newest[mod]
        print(f"  {mod}  v{a} in use, v{b} exists")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
