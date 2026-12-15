#!/usr/bin/env python3
"""Where should the #509 distance live in ClickHouse? A, B or C, on BOMHort's
own sbom_packages DDL (migration 002), on the ClickHouse server image BOMHort's
docker-compose.yml pins (clickhouse/clickhouse-server:24.12).

  A  parallel arrays on sbom_packages (package_version_distance), as #509 proposes
  B  package_facts: one row per distinct PURL (ReplacingMergeTree), joined at read time
  C  B, plus sbom_signal_summary: one row per SBOM with precomputed counts,
     rewritten by the daily refresh

ctrl-cmf/depsurvey already measured A and B; C is the addition here.

Corpus: the 16 SBOMs of bomhort-coverage (results/components.csv), cloned to N
SBOMs with fresh sbom_ids. Each clone drops a random 0-15% of its packages so
that clones are not byte-identical. Clones are generated inside ClickHouse. Clones still compress better than a real
fleet: read the ratios, not the megabytes.

Usage (stdlib only; a ClickHouse server on localhost:8123):
  docker run -d --name ch-bench -p 8123:8123 -e CLICKHOUSE_SKIP_USER_SETUP=1 clickhouse/clickhouse-server:24.12
  python ch_bench.py <BOMHort repo> <components.csv> <N> [<N> ...]
"""
import csv, json, random, statistics, sys, time, urllib.error, urllib.parse, urllib.request, uuid
from pathlib import Path

CH = "http://localhost:8123/"


class Session:
    """Minimal ClickHouse HTTP client: one database per run."""

    def __init__(self, db):
        self.db = db
        self._post(f"DROP DATABASE IF EXISTS {db}", use_db=False)
        self._post(f"CREATE DATABASE {db}", use_db=False)

    def _post(self, sql, fmt=None, use_db=True):
        params = {"database": self.db} if use_db else {}
        if fmt:
            sql = sql.rstrip() + f" FORMAT {fmt}" if "FORMAT" not in sql else sql
        req = urllib.request.Request(CH + "?" + urllib.parse.urlencode(params), data=sql.encode("utf-8"))
        try:
            with urllib.request.urlopen(req, timeout=3600) as r:
                return r.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{e.code}: {e.read().decode('utf-8', 'replace')[:500]}\nSQL: {sql[:300]}") from None

    def query(self, sql, fmt=None):
        return self._post(sql, fmt)

    def close(self):
        self._post(f"DROP DATABASE IF EXISTS {self.db}", use_db=False)

REPEAT = 7


def load_corpus(path):
    sboms, dist = {}, {}
    for r in csv.DictReader(open(path, encoding="utf-8")):
        sboms.setdefault(r["sbom"], []).append(r["purl"])
        dist[r["purl"]] = int(r["distance"])
    return sboms, dist


def ddl(repo):
    text = (Path(repo) / "db/migrations/002_create_sbom_packages.up.sql").read_text(encoding="utf-8")
    return "\n".join(l for l in text.splitlines() if not l.strip().startswith("--"))


def timed(sess, sql):
    sess.query(sql)  # warm
    ts = []
    for _ in range(REPEAT):
        t0 = time.perf_counter()
        sess.query(sql)
        ts.append((time.perf_counter() - t0) * 1000)
    return round(statistics.median(ts), 1)


def once(sess, sql):
    t0 = time.perf_counter()
    sess.query(sql)
    return round((time.perf_counter() - t0) * 1000, 1)


def table_bytes(sess, table):
    r = sess.query(f"SELECT sum(bytes_on_disk) FROM system.parts WHERE active AND database = currentDatabase() AND table = '{table}'", "CSV")
    return int(str(r).strip() or 0)


def column_bytes(sess, table, column):
    r = sess.query(f"SELECT sum(data_compressed_bytes) FROM system.columns WHERE database = currentDatabase() AND table = '{table}' AND name = '{column}'", "CSV")
    return int(str(r).strip() or 0)


def run(repo, corpus_csv, n_sboms, seed=1):
    sboms, dist = load_corpus(corpus_csv)
    names = sorted(sboms)
    rng = random.Random(seed)
    sess = Session(f"bench_{n_sboms}")
    try:
        sess.query(ddl(repo))
        # A: the arrays #509 proposes, added like a migration would.
        sess.query("ALTER TABLE sbom_packages ADD COLUMN package_version_distance Array(UInt8)")

        # Load the 16 base SBOMs once, then clone them inside ClickHouse to N
        # SBOMs with fresh sbom_ids. Each clone drops a random 0-15% of its
        # packages (seeded per clone), so clones are not byte-identical.
        sess.query("CREATE TABLE base (source_file String, purls Array(String)) ENGINE = Memory")
        sess.query("INSERT INTO base FORMAT JSONEachRow\n" + "\n".join(
            json.dumps({"source_file": n, "purls": sboms[n]}) for n in names))
        sess.query(f"""INSERT INTO sbom_packages (sbom_id, source_file, package_names, package_versions, package_purls)
            SELECT generateUUIDv4(number), source_file, kept, kept, kept FROM (
              SELECT number, b.source_file AS source_file,
                     arrayFilter((p, i) -> (cityHash64(number, i) % 1000) >= (cityHash64(number) % 150), b.purls, arrayEnumerate(b.purls)) AS kept
              FROM numbers({n_sboms}) AS n
              INNER JOIN (SELECT rowNumberInAllBlocks() AS idx, source_file, purls FROM base) AS b
              ON (n.number % {len(names)}) = b.idx)""")
        total_pkgs = int(sess.query("SELECT sum(length(package_purls)) FROM sbom_packages", "CSV").strip())
        sess.query("OPTIMIZE TABLE sbom_packages FINAL")

        # B: one fact row per distinct PURL.
        sess.query("""CREATE TABLE package_facts (
            purl String, signal LowCardinality(String), value String,
            distance UInt8, status LowCardinality(String), reason LowCardinality(String),
            source LowCardinality(String), data_date Nullable(DateTime), fetched_at DateTime DEFAULT now()
        ) ENGINE = ReplacingMergeTree(fetched_at) ORDER BY (signal, purl)""")
        facts = "\n".join(json.dumps({"purl": p, "signal": "latest_version", "value": "", "distance": d,
                                      "status": "ok" if d != 255 else "not_evaluated",
                                      "reason": "" if d != 255 else "version_range", "source": "deps.dev"})
                          for p, d in dist.items())
        sess.query("INSERT INTO package_facts (purl, signal, value, distance, status, reason, source) FORMAT JSONEachRow\n" + facts)
        sess.query("OPTIMIZE TABLE package_facts FINAL")

        # C: one summary row per SBOM.
        sess.query("""CREATE TABLE sbom_signal_summary (
            sbom_id UUID, packages UInt32, major_behind UInt32, minor_behind UInt32,
            patch_behind UInt32, not_evaluated UInt32, computed_at DateTime DEFAULT now()
        ) ENGINE = ReplacingMergeTree(computed_at) ORDER BY sbom_id""")

        # Refresh reads facts through a hashed dictionary, the usual ClickHouse
        # way to look up a small table from inside array functions.
        dict_name = f"{sess.db}.facts_dict"
        sess.query(f"""CREATE DICTIONARY {dict_name} (purl String, distance UInt8)
            PRIMARY KEY purl
            SOURCE(CLICKHOUSE(QUERY 'SELECT purl, distance FROM {sess.db}.package_facts FINAL WHERE signal = \\'latest_version\\''))
            LIFETIME(0) LAYOUT(COMPLEX_KEY_HASHED())""")
        sess.query(f"SYSTEM RELOAD DICTIONARY {dict_name}")
        d = f"dictGetOrDefault('{dict_name}', 'distance', tuple(p), toUInt8(255))"

        # Refresh: what the daily pass costs once facts changed.
        refresh_a = once(sess,
                         "INSERT INTO sbom_packages (ingested_at, sbom_id, source_file, package_names, package_versions, package_purls, package_version_distance) "
                         "SELECT now() + 1, sbom_id, source_file, package_names, package_versions, package_purls, "
                         f"arrayMap(p -> {d}, package_purls) FROM sbom_packages FINAL")
        sess.query("OPTIMIZE TABLE sbom_packages FINAL")
        refresh_c = once(sess,
                         "INSERT INTO sbom_signal_summary (sbom_id, packages, major_behind, minor_behind, patch_behind, not_evaluated) "
                         "SELECT sbom_id, length(package_purls), "
                         f"arrayCount(x -> x = 3, ds), arrayCount(x -> x = 2, ds), arrayCount(x -> x = 1, ds), arrayCount(x -> x = 255, ds) "
                         f"FROM (SELECT sbom_id, package_purls, arrayMap(p -> {d}, package_purls) AS ds FROM sbom_packages FINAL)")
        sess.query("OPTIMIZE TABLE sbom_signal_summary FINAL")

        one = str(sess.query("SELECT toString(sbom_id) FROM sbom_packages FINAL ORDER BY length(package_purls) DESC LIMIT 1", "CSV")).strip().strip('"')

        q_dash = {
            "A": "SELECT count() FROM sbom_packages FINAL WHERE has(package_version_distance, 3)",
            "B": "SELECT uniqExact(s.sbom_id) FROM (SELECT sbom_id, arrayJoin(package_purls) AS purl FROM sbom_packages FINAL) AS s "
                 "INNER JOIN (SELECT purl FROM package_facts FINAL WHERE signal = 'latest_version' AND distance = 3) AS f USING purl",
            "C": "SELECT count() FROM sbom_signal_summary FINAL WHERE major_behind > 0",
        }
        q_detail = {  # the dependency tab of the largest SBOM: every package with its distance
            "A": f"SELECT arrayJoin(arrayZip(package_purls, package_version_distance)) FROM sbom_packages FINAL WHERE sbom_id = '{one}' FORMAT Null",
            "B": f"SELECT s.purl, f.distance FROM (SELECT arrayJoin(package_purls) AS purl FROM sbom_packages FINAL WHERE sbom_id = '{one}') AS s "
                 f"LEFT JOIN (SELECT purl, distance FROM package_facts FINAL WHERE signal = 'latest_version') AS f USING purl FORMAT Null",
        }
        q_detail["C"] = q_detail["B"]

        res = {
            "sboms": n_sboms, "package_rows": total_pkgs, "distinct_purls": len(dist),
            "sbom_packages_bytes_without_signal": table_bytes(sess, "sbom_packages") - column_bytes(sess, "sbom_packages", "package_version_distance"),
            "added_bytes": {"A": column_bytes(sess, "sbom_packages", "package_version_distance"),
                            "B": table_bytes(sess, "package_facts"),
                            "C": table_bytes(sess, "package_facts") + table_bytes(sess, "sbom_signal_summary")},
            "dashboard_ms": {k: timed(sess, v) for k, v in q_dash.items()},
            "detail_ms": {k: timed(sess, v) for k, v in q_detail.items()},
            "refresh_ms": {"A": refresh_a, "B": 0, "C": refresh_c},
            "dashboard_answer": {k: str(sess.query(v, "CSV")).strip() for k, v in q_dash.items()},
        }
        return res
    finally:
        sess.close()


def main():
    repo, corpus = sys.argv[1], sys.argv[2]
    out = []
    for n in map(int, sys.argv[3:]):
        r = run(repo, corpus, n)
        print(json.dumps(r), flush=True)
        out.append(r)
    Path("bench_results.json").write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
