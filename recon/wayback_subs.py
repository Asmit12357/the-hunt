#!/usr/bin/env python3
"""Per-subdomain Wayback/CDX URL harvesting.

Runs one Wayback CDX query per subdomain (or invokes the `waybackurls` binary
when --engine waybackurls is chosen) to recover archived URLs, cached pages,
query-bearing URLs, and interesting endpoints that live crawling/fuzzing misses.

This only talks to web.archive.org (passive third-party data). It does not send
requests to any NASA host. Outputs are written as text/TSV/JSON files and are
intended to be stored in the private workspace, not committed to the public repo.

Examples:
    python3 recon/wayback_subs.py globe.gov \
      --out ../nasa/recon/output/globe.gov/wayback_subs

    python3 recon/wayback_subs.py globe.gov \
      --hosts-file ../nasa/recon/output/globe.gov/subdomains.txt \
      --out ../nasa/recon/output/globe.gov/wayback_subs \
      --delay 1.0 --limit 5000 --resume
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from reconlib import (
    ALLOWED_ROOTS, RateLimiter, fetch, in_scope_host, log, normalize_subdomain,
    normalize_url, text_of, url_host, url_path,
)

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131 Safari/537.36 NASA-VDP-Recon/1.0"
INTERESTING_RE = re.compile(
    r"(api|auth|login|signin|sign-in|logout|admin|account|user|profile|upload|download|"
    r"export|import|file|files|debug|actuator|swagger|openapi|api-docs|jsonws|graphql|"
    r"token|oauth|sso|saml|redirect|callback|proxy|search|query|data|report|document|"
    r"portal|config|backup|\.git|\.env|backup|old|test|dev|staging)", re.I
)
SKIP_URL_RE = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp4|mp3|avi|mov|zip|gz|tar|pdf)(?:\?|$)", re.I)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("._") or "host"


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def find_waybackurls() -> str | None:
    cands = [
        shutil.which("waybackurls"),
        Path.home() / ".local" / "bin" / "waybackurls",
        Path.home() / "go" / "bin" / "waybackurls",
        Path("/tmp/opencode/bin") / "waybackurls",
    ]
    for c in cands:
        if c and Path(c).is_file() and Path(c).stat().st_mode & 0o111:
            return str(c)
    return None


def locate_hosts_file(domain: str, args) -> Path:
    if args.hosts_file:
        return Path(args.hosts_file).expanduser().resolve()
    here = Path(__file__).resolve().parent
    candidates = [
        here / "output" / domain / "subdomains.txt",
        here.parent.parent / "nasa" / "recon" / "output" / domain / "subdomains.txt",
        Path.cwd() / "output" / domain / "subdomains.txt",
    ]
    for c in candidates:
        if c.is_file():
            return c
    raise FileNotFoundError(
        "subdomains.txt not found; pass --hosts-file or run recon.py first. Looked in: "
        + ", ".join(str(c) for c in candidates)
    )


def load_hosts(domain: str, args) -> list[str]:
    path = locate_hosts_file(domain, args)
    log(f"hosts file: {path}")
    hosts = set()
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        h = normalize_subdomain(line, domain)
        if h:
            hosts.add(h)
    if args.include_root:
        hosts.add(domain)
    out = sorted(hosts)
    if args.max_hosts and args.max_hosts > 0:
        out = out[: args.max_hosts]
    if not out:
        raise ValueError(f"no valid in-scope hosts for {domain} in {path}")
    return out


def cdx_url(host: str, args) -> str:
    params = {
        "url": host + "/*",
        "output": "json",
        "fl": "timestamp,original,statuscode,mimetype,length",
        "collapse": "urlkey",
        "limit": str(args.limit),
    }
    if args.only_200:
        params["filter"] = "statuscode:200"
    return "https://web.archive.org/cdx/search/cdx?" + urlencode(params)


def parse_cdx_body(body: bytes) -> list[dict]:
    txt = text_of(body).strip()
    if not txt.startswith("["):
        raise ValueError(txt[:160])
    rows = json.loads(txt)
    if not rows:
        return []
    header = [str(c).strip().lower() for c in rows[0]]
    idx = {name: i for i, name in enumerate(header)}
    if "original" not in idx:
        # Fallback for the documented fl order.
        idx = {"timestamp": 0, "original": 1, "statuscode": 2, "mimetype": 3, "length": 4}
    out = []
    for row in rows[1:]:
        if not isinstance(row, list):
            continue
        def col(name):
            i = idx.get(name)
            return row[i] if i is not None and i < len(row) else ""
        out.append({
            "timestamp": str(col("timestamp")),
            "url": str(col("original")),
            "status": str(col("statuscode")),
            "mimetype": str(col("mimetype")),
            "length": str(col("length")),
        })
    return out


def query_cdx(host: str, domain: str, args, limiter: RateLimiter, raw_dir: Path):
    raw_path = raw_dir / f"{safe_name(host)}.json"
    meta = {"host": host, "engine": "cdx", "attempts": 0, "rows": 0, "urls": 0, "error": None, "elapsed_sec": 0.0}
    started = time.monotonic()
    if args.resume and raw_path.is_file() and raw_path.stat().st_size > 0:
        try:
            rows = parse_cdx_body(raw_path.read_bytes())
            meta.update({"rows": len(rows), "resumed": True, "urls": len(rows),
                         "elapsed_sec": round(time.monotonic() - started, 1)})
            return rows, meta
        except Exception as e:
            meta["resume_error"] = str(e)[:200]
    url = cdx_url(host, args)
    last_err = None
    for attempt in range(args.retries + 1):
        meta["attempts"] += 1
        fr = fetch(url, limiter, timeout=args.timeout, max_bytes=args.max_bytes, allow_redirects=True)
        if fr.get("ok") and fr.get("status") == 200:
            try:
                rows = parse_cdx_body(fr["content"])
                raw_dir.mkdir(parents=True, exist_ok=True)
                raw_path.write_bytes(fr["content"])
                meta.update({"rows": len(rows), "urls": len(rows),
                             "elapsed_sec": round(time.monotonic() - started, 1)})
                return rows, meta
            except Exception as e:
                last_err = f"parse: {e}"
        elif not fr.get("ok"):
            last_err = fr.get("error") or "request failed"
        else:
            last_err = f"HTTP {fr.get('status')}: {text_of(fr.get('content') or b'', max_chars=160).strip()}"
        status = fr.get("status")
        if not fr.get("ok") or status in (429, 500, 502, 503, 504):
            if attempt < args.retries:
                wait = min(30.0, 3.0 * (2 ** attempt))
                ra = (fr.get("headers") or {}).get("retry-after")
                if ra:
                    try:
                        wait = max(wait, min(60.0, float(ra)))
                    except ValueError:
                        pass
                log(f"  {host}: {last_err}; retrying in {wait:.0f}s")
                time.sleep(wait)
                continue
        break
    meta["error"] = last_err or "unknown error"
    meta["elapsed_sec"] = round(time.monotonic() - started, 1)
    return [], meta


def query_waybackurls(host: str, args, limiter: RateLimiter):
    meta = {"host": host, "engine": "waybackurls", "attempts": 1, "rows": 0, "urls": 0, "error": None, "elapsed_sec": 0.0}
    started = time.monotonic()
    binary = find_waybackurls()
    if not binary:
        meta.update({"error": "waybackurls binary not found (run setup_external_tools.sh)", "attempts": 0})
        return [], meta
    limiter.wait()
    rows = []
    try:
        cp = subprocess.run(
            [binary, "-no-subs"], input=host + "\n", capture_output=True, text=True,
            timeout=max(20, int(args.timeout)),
        )
        for line in (cp.stdout or "").splitlines():
            u = line.strip()
            if u:
                rows.append({"timestamp": "", "url": u, "status": "", "mimetype": "", "length": ""})
        if cp.returncode != 0:
            meta["error"] = f"waybackurls exit {cp.returncode}: {' '.join((cp.stderr or '').split())[-200:]}"
        meta.update({"rows": len(rows), "urls": len(rows)})
    except subprocess.TimeoutExpired:
        meta["error"] = "waybackurls timeout"
    except Exception as e:
        meta["error"] = f"{type(e).__name__}: {e}"
    meta["elapsed_sec"] = round(time.monotonic() - started, 1)
    return rows, meta


def endpoint_score(url: str) -> int:
    path = url_path(url).lower()
    score = 0
    if "?" in url:
        score += 1
    for kw in ("/api/", "/v1/", "/v2/", "swagger", "openapi", "api-docs", "jsonws", "graphql"):
        if kw in path:
            score += 3
    for kw in ("login", "signin", "auth", "admin", "account", "user", "upload", "download",
               "export", "import", "file", "debug", "actuator", "token", "oauth", "sso",
               "saml", "redirect", "callback", "proxy", "search", "query", "data", "report"):
        if kw in path:
            score += 1
    if re.search(r"\.(json|xml|do|action|jsp|php|aspx?)(\?|$)", path):
        score += 2
    return score


def build_outputs(domain: str, args, hosts_file: Path, hosts: list[str], host_results: list[dict], all_records: dict, started_iso: str, started_ts: float, out_dir: Path):
    # all_records maps normalized URL -> record (with host)
    excluded = []
    rows = []
    for u, rec in all_records.items():
        if not in_scope_host(url_host(u), domain):
            excluded.append(u)
            continue
        rows.append(rec)
    rows.sort(key=lambda r: (r.get("host", ""), r.get("url", "")))
    write_text(out_dir / "wayback_urls.txt", "\n".join(r["url"] for r in rows) + ("\n" if rows else ""))
    tsv = ["host\ttimestamp\tstatus\tmimetype\tlength\turl"]
    for r in rows:
        tsv.append("\t".join([
            str(r.get("host", "")), str(r.get("timestamp", "")), str(r.get("status", "")),
            str(r.get("mimetype", "")), str(r.get("length", "")), str(r.get("url", "")),
        ]))
    write_text(out_dir / "wayback_urls.tsv", "\n".join(tsv) + "\n")
    urls_200 = sorted(r["url"] for r in rows if str(r.get("status")) == "200")
    write_text(out_dir / "cache_urls_200.txt", "\n".join(urls_200) + ("\n" if urls_200 else ""))
    with_params = sorted(r["url"] for r in rows if "?" in r["url"])
    write_text(out_dir / "urls_with_params.txt", "\n".join(with_params) + ("\n" if with_params else ""))

    scored = []
    for r in rows:
        s = endpoint_score(r["url"])
        if s > 0:
            scored.append((s, r["url"]))
    scored.sort(key=lambda x: (-x[0], x[1]))
    write_text(out_dir / "endpoints_interesting.txt", "".join(f"{s}\t{u}\n" for s, u in scored))

    param_counts = Counter()
    param_samples = {}
    for r in rows:
        try:
            q = urlsplit(r["url"]).query
        except ValueError:
            continue
        if not q:
            continue
        for name in parse_qs(q, keep_blank_values=True):
            param_counts[name] += 1
            param_samples.setdefault(name, r["url"])
    write_text(out_dir / "parameters.txt", "".join(
        f"{name}\t{count}\t{param_samples.get(name, '')}\n"
        for name, count in sorted(param_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ))

    host_summary_rows = ["host\tengine\tstatus\ttab_attempts\trows\tunique_urls\tstatus_200\twith_params\terror\telapsed_sec"]
    status_all = Counter()
    mime_all = Counter()
    for res in host_results:
        h = res["host"]
        hurls = [r for r in rows if r.get("host") == h]
        sc = Counter(str(r.get("status")) for r in hurls)
        status_all.update(sc)
        mime_all.update(str(r.get("mimetype")) for r in hurls)
        host_summary_rows.append("\t".join([
            h, str(res.get("engine", "")), "ok" if not res.get("error") else "error",
            str(res.get("attempts", 0)), str(res.get("rows", 0)), str(len(hurls)),
            str(sc.get("200", 0)), str(sum(1 for r in hurls if "?" in r["url"])),
            str(res.get("error") or "").replace("\t", " ").replace("\n", " ")[:200],
            str(res.get("elapsed_sec", 0)),
        ]))
    write_text(out_dir / "hosts_wayback.tsv", "\n".join(host_summary_rows) + "\n")

    per_host = [
        {
            "host": r["host"], "engine": r.get("engine"), "attempts": r.get("attempts", 0),
            "rows": r.get("rows", 0), "unique_urls": sum(1 for x in rows if x.get("host") == r["host"]),
            "status_200": sum(1 for x in rows if x.get("host") == r["host"] and str(x.get("status")) == "200"),
            "with_params": sum(1 for x in rows if x.get("host") == r["host"] and "?" in x["url"]),
            "error": r.get("error"), "resumed": bool(r.get("resumed")),
            "elapsed_sec": r.get("elapsed_sec", 0),
        }
        for r in host_results
    ]
    summary = {
        "meta": {
            "target": domain, "generated_at": now_iso(), "started_at": started_iso,
            "duration_sec": round(time.time() - started_ts, 1),
            "hosts_file": str(hosts_file), "engine": args.engine,
            "mode": "passive third-party Wayback CDX only (no requests to NASA hosts)",
            "out_dir": str(out_dir),
            "limits": {
                "delay_sec": args.delay, "timeout_sec": args.timeout, "limit_per_host": args.limit,
                "retries": args.retries, "workers": args.workers, "only_200": bool(args.only_200),
                "max_hosts": args.max_hosts,
            },
            "rules": "NASA Bugcrowd VDP: passive archive data only; validate manually before reporting.",
        },
        "counts": {
            "hosts_input": len(hosts),
            "hosts_queried": len(host_results),
            "hosts_with_results": sum(1 for h in per_host if h["unique_urls"] > 0),
            "hosts_failed": sum(1 for h in per_host if h.get("error")),
            "total_rows": sum(r.get("rows", 0) for r in host_results),
            "unique_urls": len(rows),
            "status_200_urls": len(urls_200),
            "urls_with_params": len(with_params),
            "interesting_endpoints": len(scored),
            "excluded_out_of_scope": len(excluded),
        },
        "status_counts": dict(status_all.most_common()),
        "mimetype_counts": dict(mime_all.most_common(30)),
        "hosts": per_host,
        "top_hosts": sorted(per_host, key=lambda h: (-h["unique_urls"], h["host"]))[:100],
        "failures": [{"host": h["host"], "error": h.get("error")} for h in per_host if h.get("error")],
    }
    write_text(out_dir / "wayback_summary.json", json.dumps(summary, indent=2))
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Per-subdomain Wayback/CDX URL harvester (passive, no requests to target hosts)")
    parser.add_argument("domain", help="root domain in scope: nasa.gov, usgeo.gov, or globe.gov")
    parser.add_argument("--hosts-file", default=None, help="path to subdomains.txt (one host per line)")
    parser.add_argument("--out", default=None, help="output directory (default: recon/output/<domain>/wayback_subs)")
    parser.add_argument("--engine", choices=("cdx", "waybackurls"), default="cdx", help="cdx = built-in CDX API with status/mime metadata (recommended); waybackurls = invoke installed binary")
    parser.add_argument("--delay", type=float, default=1.0, help="minimum seconds between archive requests (default 1.0)")
    parser.add_argument("--timeout", type=float, default=60.0, help="per-request timeout in seconds")
    parser.add_argument("--limit", type=int, default=5000, help="max collapsed URLs per subdomain query")
    parser.add_argument("--max-bytes", type=int, default=50_000_000, help="max response bytes per CDX query")
    parser.add_argument("--retries", type=int, default=3, help="retries on 429/5xx/network errors")
    parser.add_argument("--workers", type=int, default=1, help="concurrent archive queries (global delay still applies; keep low)")
    parser.add_argument("--max-hosts", type=int, default=0, help="cap number of hosts (0 = all)")
    parser.add_argument("--include-root", action="store_true", help="always include the root domain")
    parser.add_argument("--only-200", action="store_true", help="ask CDX for status 200 only (loses 404/302 endpoint clues)")
    parser.add_argument("--resume", action="store_true", help="reuse saved raw CDX JSON per host if present")
    parser.add_argument("--unsafe-any-domain", action="store_true", help="bypass NASA VDP root allowlist (separate authorization only)")
    args = parser.parse_args(argv)

    domain = re.sub(r"^https?://", "", args.domain.strip().lower()).split("/")[0].strip(".")
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
        parser.error("invalid domain")
    if domain not in ALLOWED_ROOTS and not args.unsafe_any_domain:
        parser.error(f"{domain} is not in NASA VDP allowlist {sorted(ALLOWED_ROOTS)}; use --unsafe-any-domain only with separate authorization")

    hosts_file = locate_hosts_file(domain, args)
    hosts = load_hosts(domain, args)
    out_dir = Path(args.out).expanduser().resolve() if args.out else Path(__file__).resolve().parent / "output" / domain / "wayback_subs"
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = out_dir / "raw" / "cdx"
    limiter = RateLimiter(args.delay)
    started_ts = time.time()
    started_iso = now_iso()
    log(f"wayback target={domain} engine={args.engine} hosts={len(hosts)} out={out_dir}")

    def work(h):
        if args.engine == "waybackurls":
            return query_waybackurls(h, args, limiter)
        return query_cdx(h, domain, args, limiter, raw_dir)

    host_results = []
    all_records = {}
    done = 0
    if args.workers <= 1:
        for h in hosts:
            rows, meta = work(h)
            host_results.append(meta)
            done += 1
            for row in rows:
                n = normalize_url(row.get("url"))
                if not n or not in_scope_host(url_host(n), domain):
                    continue
                if url_host(n) != h and h != domain:
                    continue
                all_records[n] = {**row, "url": n, "host": h}
            log(f"  [{done}/{len(hosts)}] {h}: {len(rows)} rows, {meta.get('error') or 'ok'}")
    else:
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = {ex.submit(work, h): h for h in hosts}
            for f in as_completed(futs):
                h = futs[f]
                try:
                    rows, meta = f.result()
                except Exception as e:
                    rows, meta = [], {"host": h, "error": f"{type(e).__name__}: {e}", "rows": 0}
                host_results.append(meta)
                done += 1
                for row in rows:
                    n = normalize_url(row.get("url"))
                    if not n or not in_scope_host(url_host(n), domain):
                        continue
                    if url_host(n) != h and h != domain:
                        continue
                    all_records[n] = {**row, "url": n, "host": h}
                log(f"  [{done}/{len(hosts)}] {h}: {len(rows)} rows, {meta.get('error') or 'ok'}")
    host_results.sort(key=lambda r: r["host"])
    summary = build_outputs(domain, args, hosts_file, hosts, host_results, all_records, started_iso, started_ts, out_dir)
    c = summary["counts"]
    log(f"DONE in {summary['meta']['duration_sec']}s — {c['unique_urls']} unique URLs, {c['status_200_urls']} cached 200, {c['urls_with_params']} with params, {c['interesting_endpoints']} interesting")
    log(f"  files in {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
