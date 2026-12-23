#!/usr/bin/env python3
"""Filter hosts that return HTTP 401 or 403 using ProjectDiscovery httpx.

Takes a hosts/subdomains file (one host or URL per line), asks httpx to probe
them at a low rate, and writes split lists for 401, 403, and all auth-gated
responses. It does not modify targets and does not run AuthSlicer.

Example (do not run until ready):
    python3 recon/httpx_filter_401_403.py \
      --hosts-file ../nasa/recon/output/globe.gov/subdomains.txt \
      --out ../nasa/recon/output/globe.gov/httpx_401_403

Only use against assets that are in scope for the relevant program.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def find_httpx(explicit: str | None = None) -> str | None:
    if explicit:
        p = Path(explicit).expanduser()
        return str(p) if p.is_file() and p.stat().st_mode & 0o111 else None
    candidates = [
        shutil.which("httpx"),
        Path.home() / ".local" / "bin" / "httpx",
        Path.home() / "go" / "bin" / "httpx",
        Path("/tmp/opencode/bin") / "httpx",
    ]
    for c in candidates:
        if c and Path(c).is_file() and Path(c).stat().st_mode & 0o111:
            return str(c)
    return None


def host_of(record: dict) -> str:
    for key in ("input", "url", "final_url", "host"):
        val = record.get(key)
        if not val:
            continue
        try:
            if "://" in str(val):
                return (urlsplit(str(val)).hostname or "").lower().rstrip(".")
            return str(val).split("/")[0].split(":")[0].lower().rstrip(".")
        except ValueError:
            continue
    return ""


def load_targets(path: Path) -> list[str]:
    seen = set()
    targets = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Take the first whitespace-delimited token; tolerate TSV exports.
        line = line.split()[0]
        if "://" not in line:
            line = "https://" + line
        if line not in seen:
            seen.add(line)
            targets.append(line)
    return targets


def write_lines(path: Path, items: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(items) + ("\n" if items else ""), encoding="utf-8")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Probe hosts with httpx and filter responses with HTTP 401/403"
    )
    parser.add_argument("--hosts-file", required=True, help="file with one host or URL per line")
    parser.add_argument("--out", default=None, help="output directory (default: <hosts-file dir>/httpx_401_403)")
    parser.add_argument("--httpx-bin", default=None, help="explicit path to httpx binary")
    parser.add_argument("--rate-limit", type=int, default=2, help="httpx requests per second (default 2)")
    parser.add_argument("--threads", type=int, default=1, help="httpx worker threads (default 1)")
    parser.add_argument("--timeout", type=int, default=12, help="per-host timeout seconds (default 12)")
    parser.add_argument("--retries", type=int, default=0, help="httpx retries (default 0)")
    parser.add_argument("--process-timeout", type=int, default=900, help="overall httpx timeout seconds (default 900)")
    args = parser.parse_args(argv)

    hosts_file = Path(args.hosts_file).expanduser().resolve()
    if not hosts_file.is_file():
        parser.error(f"hosts file not found: {hosts_file}")
    binary = find_httpx(args.httpx_bin)
    if not binary:
        parser.error("httpx binary not found; install it or pass --httpx-bin /path/to/httpx")

    targets = load_targets(hosts_file)
    if not targets:
        parser.error(f"no targets found in {hosts_file}")

    out_dir = Path(args.out).expanduser().resolve() if args.out else hosts_file.parent / "httpx_401_403"
    out_dir.mkdir(parents=True, exist_ok=True)
    input_path = out_dir / "targets_input.txt"
    input_path.write_text("\n".join(targets) + "\n", encoding="utf-8")

    rate = max(1, int(args.rate_limit))
    threads = max(1, int(args.threads))
    cmd = [
        binary, "-l", str(input_path),
        "-silent", "-json",
        "-mc", "401,403",
        "-status-code", "-title", "-tech-detect", "-server", "-web-server",
        "-follow-redirects",
        "-rate-limit", str(rate), "-threads", str(threads),
        "-timeout", str(max(1, int(args.timeout))), "-retries", str(max(0, int(args.retries))),
        "-no-color", "-disable-update-check",
    ]

    started = time.monotonic()
    stdout = ""
    stderr = ""
    returncode = None
    error = None
    try:
        cp = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=max(10, int(args.process_timeout)),
        )
        stdout, stderr, returncode = cp.stdout or "", cp.stderr or "", cp.returncode
    except subprocess.TimeoutExpired as e:
        stdout = (e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or ""))
        stderr = (e.stderr.decode() if isinstance(e.stderr, bytes) else (e.stderr or ""))
        error = f"httpx timeout after {args.process_timeout}s"

    raw_path = out_dir / "httpx_matches.jsonl"
    raw_path.write_text(stdout, encoding="utf-8")
    if stderr:
        (out_dir / "httpx.stderr.txt").write_text(stderr, encoding="utf-8")

    records = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        rec = {
            "input": obj.get("input"),
            "host": host_of(obj),
            "url": obj.get("url"),
            "final_url": obj.get("final_url") or obj.get("url"),
            "status_code": obj.get("status_code"),
            "title": obj.get("title"),
            "webserver": obj.get("webserver") or obj.get("server"),
            "tech": obj.get("tech") or [],
            "failed": obj.get("failed", False),
        }
        records.append(rec)

    status_counts = Counter(str(r.get("status_code")) for r in records)
    by_status = {401: [], 403: []}
    hosts_by_status = {401: set(), 403: set()}
    for r in records:
        try:
            code = int(r.get("status_code"))
        except (TypeError, ValueError):
            continue
        if code not in by_status:
            continue
        url = r.get("final_url") or r.get("url") or r.get("input") or ""
        if url:
            by_status[code].append(url)
        if r.get("host"):
            hosts_by_status[code].add(r["host"])

    urls_401 = sorted(set(by_status[401]))
    urls_403 = sorted(set(by_status[403]))
    hosts_401 = sorted(hosts_by_status[401])
    hosts_403 = sorted(hosts_by_status[403])
    hosts_all = sorted(hosts_by_status[401] | hosts_by_status[403])

    write_lines(out_dir / "status_401_urls.txt", urls_401)
    write_lines(out_dir / "status_403_urls.txt", urls_403)
    write_lines(out_dir / "status_401_hosts.txt", hosts_401)
    write_lines(out_dir / "status_403_hosts.txt", hosts_403)
    write_lines(out_dir / "auth_gated_urls.txt", sorted(set(urls_401 + urls_403)))
    write_lines(out_dir / "auth_gated_hosts.txt", hosts_all)

    tsv = ["host\tstatus\tfinal_url\ttitle\twebserver\ttech"]
    for r in sorted(records, key=lambda x: (str(x.get("status_code")), x.get("host") or "", x.get("final_url") or "")):
        tsv.append("\t".join([
            str(r.get("host") or ""),
            str(r.get("status_code") or ""),
            str(r.get("final_url") or ""),
            str(r.get("title") or "").replace("\t", " ").replace("\n", " "),
            str(r.get("webserver") or "").replace("\t", " "),
            ", ".join(str(t) for t in (r.get("tech") or [])).replace("\t", " "),
        ]))
    (out_dir / "auth_gated.tsv").write_text("\n".join(tsv) + "\n", encoding="utf-8")

    summary = {
        "meta": {
            "generated_at": now_iso(),
            "hosts_file": str(hosts_file),
            "out_dir": str(out_dir),
            "httpx_binary": binary,
            "duration_sec": round(time.monotonic() - started, 1),
            "command": cmd,
            "filters": {"match_code": "401,403", "follow_redirects": True},
            "limits": {
                "rate_limit": rate, "threads": threads, "timeout_sec": args.timeout,
                "retries": args.retries, "process_timeout_sec": args.process_timeout,
            },
            "rules": "Use only against in-scope assets. 401/403 hosts are auth-gated candidates, not vulnerabilities.",
        },
        "counts": {
            "targets_input": len(targets),
            "matched_responses": len(records),
            "status_401_urls": len(urls_401),
            "status_403_urls": len(urls_403),
            "status_401_hosts": len(hosts_401),
            "status_403_hosts": len(hosts_403),
            "auth_gated_hosts": len(hosts_all),
        },
        "status_counts": dict(status_counts),
        "returncode": returncode,
        "error": error,
        "stderr_tail": " ".join(stderr.split())[-500:] if stderr else "",
        "files": [
            "targets_input.txt", "httpx_matches.jsonl", "auth_gated.tsv",
            "status_401_urls.txt", "status_403_urls.txt",
            "status_401_hosts.txt", "status_403_hosts.txt",
            "auth_gated_urls.txt", "auth_gated_hosts.txt", "summary.json",
        ],
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(
        f"[+] {len(targets)} inputs -> {len(records)} responses; "
        f"401 hosts: {len(hosts_401)}, 403 hosts: {len(hosts_403)} -> {out_dir}"
    )
    if error:
        print(f"[!] {error}", file=sys.stderr)
        return 1
    if returncode not in (0, None):
        print(f"[!] httpx exited with code {returncode}", file=sys.stderr)
        return returncode
    return 0


if __name__ == "__main__":
    sys.exit(main())
