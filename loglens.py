#!/usr/bin/env python3
"""loglens: parse web/app logs, aggregate into SQLite, emit an HTML report."""

import argparse
import html
import os
import re
import sqlite3
import sys
from collections import defaultdict
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS lines (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    ts TEXT,
    remote_addr TEXT,
    method TEXT,
    path TEXT,
    status INTEGER,
    bytes_sent INTEGER,
    level TEXT,
    message TEXT
);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    started TEXT NOT NULL,
    total_lines INTEGER,
    parsed_lines INTEGER
);
"""

# Apache/Nginx combined log format, e.g.:
# 127.0.0.1 - - [10/Dec/2026:14:03:22 +0000] "GET /index.html HTTP/1.1" 200 1234
ACCESS_RE = re.compile(
    r'^(?P<addr>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)'
)

# Generic app log, e.g.: 2026-12-11 14:03:22,123 ERROR something went wrong
APP_RE = re.compile(
    r'^(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)\s+'
    r'(?P<level>TRACE|DEBUG|INFO|WARN(?:ING)?|ERROR|CRITICAL)\b\s*(?P<msg>.*)$',
    re.IGNORECASE,
)

# Common scanner/probe paths. Matched with startswith() so query strings
# like /wp-login.php?action=login still count.
SUSPICIOUS_PATHS = ("/wp-login.php", "/.env", "/admin", "/phpmyadmin", "/.git", "/xmlrpc.php")


def parse_line(line):
    m = ACCESS_RE.match(line)
    if m:
        d = m.groupdict()
        return {
            "ts": d["ts"], "remote_addr": d["addr"], "method": d["method"],
            "path": d["path"], "status": int(d["status"]),
            "bytes_sent": int(d["bytes"]) if d["bytes"] != "-" else 0,
            "level": None, "message": None,
        }
    m = APP_RE.match(line)
    if m:
        d = m.groupdict()
        return {
            "ts": d["ts"], "remote_addr": None, "method": None, "path": None,
            "status": None, "bytes_sent": 0,
            "level": d["level"].upper(), "message": d["msg"],
        }
    return None


def ingest(conn, source, fresh=False):
    if fresh:
        # Avoid double-counting if the same file is re-ingested on a rerun.
        conn.execute("DELETE FROM lines WHERE source=?", (source,))

    total = parsed = 0
    with open(source, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            total += 1
            rec = parse_line(raw.rstrip("\n"))
            if not rec:
                continue
            parsed += 1
            conn.execute(
                "INSERT INTO lines (source, ts, remote_addr, method, path, status, bytes_sent, level, message) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (source, rec["ts"], rec["remote_addr"], rec["method"], rec["path"],
                 rec["status"], rec["bytes_sent"], rec["level"], rec["message"]),
            )
    conn.execute("INSERT INTO runs (source, started, total_lines, parsed_lines) VALUES (?,?,?,?)",
                 (source, datetime.now(timezone.utc).isoformat(), total, parsed))
    conn.commit()
    return total, parsed


def gather_stats(conn, source):
    q = lambda sql, *a: conn.execute(sql, a).fetchall()
    status = q("SELECT status, COUNT(*) FROM lines WHERE source=? AND status IS NOT NULL "
               "GROUP BY status ORDER BY 2 DESC", source)
    ip_counts = q("SELECT remote_addr, COUNT(*) c FROM lines WHERE source=? AND remote_addr IS NOT NULL "
                  "GROUP BY remote_addr ORDER BY c DESC LIMIT 10", source)
    paths = q("SELECT path, COUNT(*) c FROM lines WHERE source=? AND path IS NOT NULL "
              "GROUP BY path ORDER BY c DESC LIMIT 10", source)
    levels = q("SELECT level, COUNT(*) FROM lines WHERE source=? AND level IS NOT NULL "
               "GROUP BY level ORDER BY 2 DESC", source)

    # Suspicious-path hits use startswith() so query strings don't hide a probe.
    all_paths = conn.execute(
        "SELECT path FROM lines WHERE source=? AND path IS NOT NULL", (source,)
    ).fetchall()
    sus = {p: 0 for p in SUSPICIOUS_PATHS}
    for (path,) in all_paths:
        for p in SUSPICIOUS_PATHS:
            if path.startswith(p):
                sus[p] += 1

    by_hour = defaultdict(int)
    for (ts,) in conn.execute("SELECT ts FROM lines WHERE source=? AND ts IS NOT NULL", (source,)):
        m = re.search(r'(\d{2}):(\d{2}):\d{2}', ts or "")
        if m:
            by_hour[int(m.group(1))] += 1

    return {"status": status, "ips": ip_counts, "paths": paths, "levels": levels,
            "sus": sus, "hours": by_hour}


def render_html(source, stats, total, parsed):
    e = html.escape

    def table(title, rows, head):
        if not rows:
            return f"<h2>{e(title)}</h2><p class=empty>none</p>"
        cells = "".join(f"<tr><td>{e(str(a))}</td><td>{e(str(b))}</td></tr>" for a, b in rows)
        return f"<h2>{e(title)}</h2><table><tr><th>{e(head[0])}</th><th>{e(head[1])}</th></tr>{cells}</table>"

    maxhour = max(stats["hours"].values(), default=1)
    bars = "".join(
        f"<div class=bar><span class=lbl>{h:02d}</span>"
        f"<span class=fill style=width:{stats['hours'].get(h, 0) / maxhour * 100:.1f}%></span>"
        f"<span class=num>{stats['hours'].get(h, 0)}</span></div>" for h in range(24)
    )
    sus_rows = "".join(f"<tr><td>{e(p)}</td><td>{n}</td></tr>"
                       for p, n in stats["sus"].items() if n)

    return f"""<!doctype html>
<html lang=en><meta charset=utf-8>
<title>loglens: {e(source)}</title>
<style>
 body{{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#222}}
 table{{border-collapse:collapse;margin:.5rem 0 1.5rem}}
 td,th{{border:1px solid #ddd;padding:.3rem .7rem;text-align:left}}th{{background:#f4f4f4}}
 h2{{border-bottom:1px solid #ccc;padding-bottom:.2rem;margin-top:2rem}}
 .empty{{color:#999;font-style:italic}}
 .bar{{display:flex;align-items:center;gap:.4rem;font:12px monospace}}
 .lbl{{width:2rem;color:#666}}.fill{{height:.8rem;background:#3b82f6;display:inline-block}}
 .num{{color:#666}}
 .stat{{display:inline-block;background:#eef3ff;border:1px solid #cddafc;border-radius:6px;padding:.5rem 1rem;margin-right:.5rem}}
 .stat b{{display:block;font-size:1.4rem}}
</style>
<h1>loglens report</h1>
<p class=empty>source: {e(source)}</p>
<div>
 <div class=stat><b>{total}</b>lines</div>
 <div class=stat><b>{parsed}</b>parsed</div>
 <div class=stat><b>{total - parsed}</b>skipped</div>
</div>
<h2>Requests by hour (UTC offset as logged)</h2>
{bars}
{table("Response status", stats["status"], ("status", "count"))}
{table("Top source IPs", stats["ips"], ("ip", "hits"))}
{table("Top paths", stats["paths"], ("path", "hits"))}
<table><h2>Probe / suspicious paths</h2>{sus_rows or '<tr><td colspan=2 class=empty>none</td></tr>'}</table>
{table("Log levels", stats["levels"], ("level", "count"))}
</html>"""


def main(argv=None):
    ap = argparse.ArgumentParser(description="Aggregate logs into SQLite and render an HTML report.")
    ap.add_argument("logs", nargs="+", help="log files to analyze")
    ap.add_argument("--db", default="loglens.db")
    ap.add_argument("--out", default="report.html", help="HTML report path (one combined report per run)")
    ap.add_argument("--fresh", action="store_true",
                     help="clear any previously ingested rows for each source file before re-ingesting")
    args = ap.parse_args(argv)

    for f in args.logs:
        if not os.path.isfile(f):
            sys.exit(f"no such file: {f}")

    conn = sqlite3.connect(args.db)
    conn.executescript(SCHEMA)

    last_src, last_stats, last_total, last_parsed = None, None, 0, 0
    for src in args.logs:
        total, parsed = ingest(conn, src, fresh=args.fresh)
        print(f"{src}: {parsed}/{total} lines parsed")
        last_src, last_stats, last_total, last_parsed = src, gather_stats(conn, src), total, parsed

    # Note: with multiple log files, this writes one report for the *last*
    # file processed. Run once per file with a distinct --out if you want a
    # separate report per source.
    with open(args.out, "w", encoding="utf-8") as out:
        out.write(render_html(last_src, last_stats, last_total, last_parsed))
    print(f"  -> wrote {args.out}")

    conn.close()


if __name__ == "__main__":
    main()
