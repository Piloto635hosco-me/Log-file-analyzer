# Log-file-analyzer# loglens

A command-line tool that parses web server and application log files,
aggregates them into SQLite, and renders a static HTML report: traffic by
hour, response status breakdown, top source IPs, top requested paths, and
known scanner/probe paths (e.g. `/wp-login.php`, `/.env`, `/.git`).

It understands two log formats out of the box:
- **Apache/Nginx combined access logs** (`127.0.0.1 - - [10/Dec/2026:14:03:22 +0000] "GET /index.html HTTP/1.1" 200 1234`)
- **Generic app logs** with a level (`2026-12-11 14:03:22,123 ERROR something went wrong`)

## What it demonstrates

- **Regex-based log parsing** against two real-world log formats
- **SQLite** for structured storage and aggregation (`GROUP BY`, `ORDER BY`,
  parameterized queries)
- **HTML generation with proper escaping** — all values are passed through
  `html.escape` before being embedded, so a log line containing `<script>`
  can't inject into the report
- **CSS-only visualization** (an hour-by-hour traffic bar chart built with
  plain `<div>`s and widths, no JS or charting library)
- **A basic security-analyst angle**: flags requests to common
  vulnerability-scanner paths, which is the kind of first-pass triage a
  SOC or sysadmin script would do

## Requirements

- Python 3.10+
- No third-party dependencies — standard library only

## Usage

```bash
python3 loglens.py access.log
python3 loglens.py access.log app.log --out report.html
python3 loglens.py access.log --fresh   # re-run cleanly, clearing old rows for this file
```

Options:
- `--db` — SQLite database file (default: `loglens.db`)
- `--out` — HTML report path (default: `report.html`)
- `--fresh` — clear previously ingested rows for each source file before
  re-ingesting, so re-running on an updated log doesn't double-count

**Note:** when you pass multiple log files in one run, each one is ingested
into the database, but the HTML report reflects only the last file
processed. Run the tool once per file with a different `--out` if you want
a separate report per source.

## Example output

Given a mixed access/app log, `loglens` reports total vs. parsed vs.
skipped lines, a per-hour traffic chart, response status counts, the
busiest IPs and paths, and a dedicated table for any hits on known probe
paths — useful for spotting a scanner hammering `/wp-login.php` or `/.env`
at a glance.

## Known limitations

- Only two log formats are recognized; anything else is silently skipped
  (and counted under "skipped" in the summary).
- Suspicious-path matching is prefix-based against a short hardcoded list —
  it's a starting point for manual review, not a full intrusion-detection
  system.
