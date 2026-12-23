#!/usr/bin/env python3
"""Filter cached/archived URLs and endpoints with tomnomnom/gf patterns.

Runs local `gf` pattern files (`idor`, `sensitive-data`, `tokens`,
`admin-panels`) over URL lists from Wayback/CDX output and normal recon output
to surface candidates that deserve manual review:

  - potential IDOR / object-reference URLs
  - sensitive-data paths and parameters
  - tokens, keys, sessions, and JWTs appearing in cached URLs
  - admin panels, debug consoles, Swagger/Actuator/JSONWS endpoints

This is a purely local text-filtering step. It sends **no network requests** to
NASA hosts or archive.org, and it does not validate anything. Matches are
unverified leads only; test manually under the relevant program rules.

Examples:
    # Auto-select cached/archived URL files for an in-scope domain
    python3 recon/gf_url_filter.py --domain globe.gov \
      --out ../nasa/recon/output/globe.gov/gf_filter

    # Filter specific files
    python3 recon/gf_url_filter.py \
      ../nasa/recon/output/globe.gov/wayback_subs/wayback_urls.txt \
      ../nasa/recon/output/globe.gov/wayback_subs/endpoints_interesting.txt \
      --out ../nasa/recon/output/globe.gov/gf_filter

    # Only one pattern
    python3 recon/gf_url_filter.py --domain nasa.gov --patterns idor
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ALLOWED_ROOTS = ("globe.gov", "nasa.gov", "usgeo.gov")
DEFAULT_PATTERNS = ("idor", "sensitive-data", "tokens", "admin-panels")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)

# Input files auto-selected under recon/output/<domain>/ when --domain is used.
DOMAIN_INPUT_FILES = (
    "wayback_subs/wayback_urls.txt",
    "wayback_subs/cache_urls_200.txt",
    "wayback_subs/urls_with_params.txt",
    "wayback_subs/endpoints_interesting.txt",
    "urls.txt",
    "endpoints_interesting.txt",
    "api_endpoints.txt",
    "auth_endpoints.txt",
)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg: str) -> None:
    print(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {msg}", flush=True)


def find_gf(explicit: str | None = None) -> str | None:
    if explicit:
        p = Path(explicit).expanduser()
        return str(p) if p.is_file() and p.stat().st_mode & 0o111 else None
    candidates = [
        shutil.which("gf"),
        Path.home() / ".local" / "bin" / "gf",
        Path.home() / "go" / "bin" / "gf",
        Path("/tmp/opencode/bin") / "gf",
    ]
    for c in candidates:
        if c and Path(c).is_file() and Path(c).stat().st_mode & 0o111:
            return str(c)
    return None


def gf_pattern_dir() -> Path:
    """Match tomnomnom/gf's own pattern-directory selection logic."""
    cfg = Path.home() / ".config" / "gf"
    if cfg.exists():
        return cfg
    return Path.home() / ".gf"


def install_patterns(src_dir: Path, patterns: list[str]) -> tuple[Path, list[str]]:
    dst_dir = gf_pattern_dir()
    dst_dir.mkdir(parents=True, exist_ok=True)
    installed = []
    for name in patterns:
        src = src_dir / f"{name}.json"
        if not src.is_file():
            raise FileNotFoundError(f"gf pattern file missing: {src}")
        try:
            data = json.loads(src.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError(f"malformed gf pattern file {src}: {exc}") from exc
        if not data.get("pattern") and not data.get("patterns"):
            raise ValueError(f"gf pattern file has no pattern(s): {src}")
        dst = dst_dir / f"{name}.json"
        shutil.copy2(src, dst)
        installed.append(str(dst))
    return dst_dir, installed


def resolve_recon_dir(domain: str, explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if not p.is_dir():
            raise FileNotFoundError(f"recon directory not found: {p}")
        return p
    here = Path(__file__).resolve().parent
    candidates = [
        here.parent.parent / "nasa" / "recon" / "output" / domain,
        Path.cwd() / "nasa" / "recon" / "output" / domain,
        Path.cwd() / "output" / domain,
    ]
    for c in candidates:
        if c.is_dir():
            return c.resolve()
    raise FileNotFoundError(
        f"recon output directory not found for {domain}; pass --recon-dir. "
        f"Looked in: {', '.join(str(c) for c in candidates)}"
    )


def select_sources(domain: str | None, recon_dir: Path | None, explicit_inputs: list[str]) -> list[Path]:
    """Use explicit input files when given; otherwise auto-select for --domain."""
    sources: list[Path] = []
    if explicit_inputs:
        for raw in explicit_inputs:
            p = Path(raw).expanduser().resolve()
            if not p.is_file():
                raise FileNotFoundError(f"input file not found: {p}")
            if p not in sources:
                sources.append(p)
        return sources
    if domain:
        assert recon_dir is not None
        for rel in DOMAIN_INPUT_FILES:
            p = recon_dir / rel
            if p.is_file() and p.stat().st_size > 0:
                sources.append(p.resolve())
    return sources


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def in_scope(host: str, roots: tuple[str, ...]) -> bool:
    return bool(host) and any(host == r or host.endswith("." + r) for r in roots)


def extract_urls(path: Path) -> list[str]:
    urls = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = URL_RE.search(s)
        if not m:
            continue
        # URLs from recon TSV files are whitespace-delimited; trim common
        # trailing punctuation picked up from Markdown/report lines.
        url = m.group(0).rstrip(").,;]}'\"")
        if url:
            urls.append(url)
    return urls


def write_lines(path: Path, items: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(items) + ("\n" if items else ""), encoding="utf-8")


def list_gf_patterns(gf_bin: str) -> set[str]:
    cp = subprocess.run([gf_bin, "-list"], capture_output=True, text=True, timeout=30)
    if cp.returncode != 0:
        raise RuntimeError(f"`{gf_bin} -list` failed: {(cp.stderr or '').strip()}")
    return {line.strip() for line in cp.stdout.splitlines() if line.strip()}


def run_gf_pattern(gf_bin: str, pattern: str, input_file: Path, timeout: float) -> dict:
    started = time.monotonic()
    try:
        with input_file.open("r", encoding="utf-8") as fh:
            cp = subprocess.run(
                [gf_bin, pattern],
                stdin=fh,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
    except subprocess.TimeoutExpired:
        return {
            "matches": [],
            "error": f"gf timed out after {timeout}s",
            "stderr": "",
            "returncode": None,
            "elapsed_sec": round(time.monotonic() - started, 1),
        }

    stderr = (cp.stderr or "").strip()
    error = None
    if cp.returncode not in (0, 1):
        error = f"gf exited with code {cp.returncode}"
    elif stderr:
        # gf may print "no such pattern" / "malformed" but still exit 0.
        error = stderr[:500]
    if error:
        return {
            "matches": [],
            "error": error,
            "stderr": stderr[:1000],
            "returncode": cp.returncode,
            "elapsed_sec": round(time.monotonic() - started, 1),
        }

    matches = [line.strip() for line in cp.stdout.splitlines() if line.strip()]
    return {
        "matches": matches,
        "error": None,
        "stderr": stderr[:1000],
        "returncode": cp.returncode,
        "elapsed_sec": round(time.monotonic() - started, 1),
    }


def summarize_query(url: str) -> tuple[int, str]:
    try:
        q = urlsplit(url).query
    except ValueError:
        return 0, ""
    if not q:
        return 0, ""
    names = sorted(parse_qs(q, keep_blank_values=True).keys())
    return len(names), ",".join(names)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Filter cached/archived URLs with tomnomnom/gf patterns "
                    "(offline only; no network requests)"
    )
    parser.add_argument("inputs", nargs="*", help="input URL/TSV files (optional if --domain is used)")
    parser.add_argument("--domain", default=None, help="in-scope root domain; auto-selects recon/wayback URL files")
    parser.add_argument("--recon-dir", default=None, help="explicit recon output directory for --domain")
    parser.add_argument("--out", default=None, help="output directory (default: <domain recon dir>/gf_filter or <first input parent>/gf_filter)")
    parser.add_argument("--patterns", nargs="+", choices=DEFAULT_PATTERNS, default=list(DEFAULT_PATTERNS),
                        help="gf pattern names to run (default: all four)")
    parser.add_argument("--patterns-dir", default=None, help="directory containing local gf_patterns/*.json")
    parser.add_argument("--gf-bin", default=None, help="explicit path to the gf binary")
    parser.add_argument("--no-install-patterns", action="store_true",
                        help="do not copy bundled patterns into ~/.gf (or ~/.config/gf)")
    parser.add_argument("--gf-timeout", type=float, default=300.0, help="timeout per gf pattern run in seconds")
    parser.add_argument("--unsafe-any-domain", action="store_true",
                        help="bypass NASA VDP root allowlist (separate authorization only)")
    args = parser.parse_args(argv)

    domain = None
    if args.domain:
        domain = re.sub(r"^https?://", "", args.domain.strip().lower()).split("/")[0].strip(".")
        if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
            parser.error("invalid --domain")
        if domain not in ALLOWED_ROOTS and not args.unsafe_any_domain:
            parser.error(
                f"{domain} is not in NASA VDP allowlist {sorted(ALLOWED_ROOTS)}; "
                "use --unsafe-any-domain only with separate authorization"
            )

    if not domain and not args.inputs:
        parser.error("provide --domain or one or more input files")

    gf_bin = find_gf(args.gf_bin)
    if not gf_bin:
        parser.error(
            "gf binary not found; run recon/setup_external_tools.sh or install "
            "github.com/tomnomnom/gf, then pass --gf-bin if needed"
        )

    patterns_dir = (
        Path(args.patterns_dir).expanduser().resolve()
        if args.patterns_dir
        else (Path(__file__).resolve().parent / "gf_patterns")
    )
    if not patterns_dir.is_dir():
        parser.error(f"patterns directory not found: {patterns_dir}")

    pattern_dir = gf_pattern_dir()
    installed_files: list[str] = []
    if args.no_install_patterns:
        if not pattern_dir.is_dir():
            parser.error(f"gf pattern directory does not exist: {pattern_dir}")
    else:
        try:
            pattern_dir, installed_files = install_patterns(patterns_dir, args.patterns)
        except Exception as exc:
            parser.error(str(exc))

    try:
        available = list_gf_patterns(gf_bin)
    except Exception as exc:
        parser.error(str(exc))
    missing_patterns = [p for p in args.patterns if p not in available]
    if missing_patterns:
        parser.error(
            f"gf patterns not available in {pattern_dir}: {', '.join(missing_patterns)}. "
            "Run without --no-install-patterns or copy recon/gf_patterns/*.json there."
        )

    started_ts = time.time()
    started_iso = now_iso()
    recon_dir = resolve_recon_dir(domain, args.recon_dir) if domain else None

    try:
        sources = select_sources(domain, recon_dir, args.inputs)
    except Exception as exc:
        parser.error(str(exc))
    if not sources:
        parser.error("no readable non-empty input URL files found")

    scope_roots = (domain,) if domain else ALLOWED_ROOTS
    source_counts: dict[str, int] = {}
    url_sources: dict[str, set[str]] = defaultdict(set)
    out_of_scope: set[str] = set()
    raw_count = 0
    for src in sources:
        extracted = extract_urls(src)
        source_counts[str(src)] = len(extracted)
        raw_count += len(extracted)
        for url in extracted:
            host = host_of(url)
            if not args.unsafe_any_domain and not in_scope(host, scope_roots):
                out_of_scope.add(url)
                continue
            url_sources[url].add(src.name)

    urls = sorted(url_sources.keys())
    if not urls:
        parser.error("no in-scope URLs extracted from the selected input files")

    if args.out:
        out_dir = Path(args.out).expanduser().resolve()
    elif recon_dir is not None:
        out_dir = recon_dir / "gf_filter"
    else:
        out_dir = sources[0].parent / "gf_filter"
    out_dir.mkdir(parents=True, exist_ok=True)

    input_path = out_dir / "gf_input_urls.txt"
    write_lines(input_path, urls)
    log(
        f"gf filter: {len(sources)} source file(s), {len(urls)} unique in-scope URLs "
        f"({len(out_of_scope)} out-of-scope skipped) -> {out_dir}"
    )

    pattern_hits: dict[str, list[str]] = {}
    pattern_runs: dict[str, dict] = {}
    url_categories: dict[str, set[str]] = defaultdict(set)
    for name in args.patterns:
        result = run_gf_pattern(gf_bin, name, input_path, args.gf_timeout)
        pattern_runs[name] = {
            "count": len(result["matches"]),
            "returncode": result["returncode"],
            "elapsed_sec": result["elapsed_sec"],
            "error": result["error"],
            "stderr": result["stderr"],
        }
        if result["error"]:
            log(f"  {name}: ERROR: {result['error']}")
            continue
        # Keep only lines that are actual input URLs (defensive; gf prints matches).
        matched = sorted(set(result["matches"]) & set(url_sources))
        pattern_hits[name] = matched
        for u in matched:
            url_categories[u].add(name)
        write_lines(out_dir / f"gf_{name}.txt", matched)
        log(f"  {name}: {len(matched)} matching URL(s)")

    failed_patterns = [p for p, r in pattern_runs.items() if r.get("error")]
    all_matched = sorted(url_categories.keys())
    write_lines(out_dir / "gf_all_matches.txt", all_matched)

    multi = sorted(u for u, cats in url_categories.items() if len(cats) > 1)
    write_lines(out_dir / "gf_multi_category.txt", multi)

    tsv = ["url\thost\tcategories\tsource_files\tparam_count\tparam_names"]
    for u in all_matched:
        cats = ",".join(sorted(url_categories[u]))
        params_n, params = summarize_query(u)
        tsv.append("\t".join([
            u,
            host_of(u),
            cats,
            ",".join(sorted(url_sources[u])),
            str(params_n),
            params,
        ]))
    (out_dir / "gf_matches.tsv").write_text("\n".join(tsv) + "\n", encoding="utf-8")

    host_totals: Counter = Counter()
    host_cats: dict[str, Counter] = defaultdict(Counter)
    for u, cats in url_categories.items():
        h = host_of(u)
        host_totals[h] += 1
        for c in cats:
            host_cats[h][c] += 1
    host_tsv = ["host\ttotal\t" + "\t".join(args.patterns)]
    for h in sorted(host_totals, key=lambda x: (-host_totals[x], x)):
        host_tsv.append("\t".join([h, str(host_totals[h])] + [str(host_cats[h].get(p, 0)) for p in args.patterns]))
    (out_dir / "gf_by_host.tsv").write_text("\n".join(host_tsv) + "\n", encoding="utf-8")

    per_pattern_counts = {p: len(pattern_hits.get(p, [])) for p in args.patterns}
    summary = {
        "meta": {
            "generated_at": now_iso(),
            "started_at": started_iso,
            "duration_sec": round(time.time() - started_ts, 1),
            "domain": domain,
            "recon_dir": str(recon_dir) if recon_dir else None,
            "out_dir": str(out_dir),
            "gf_binary": gf_bin,
            "pattern_dir": str(pattern_dir),
            "patterns": list(args.patterns),
            "installed_pattern_files": installed_files,
            "scope_roots": list(scope_roots) if not args.unsafe_any_domain else ["ANY (unsafe override)"],
            "mode": "offline local URL filtering with tomnomnom/gf; no network requests",
            "limits": {"gf_timeout_sec": args.gf_timeout},
            "rules": "NASA Bugcrowd VDP: matches are unvalidated leads; verify manually and "
                     "never submit scan-only/theoretical findings.",
        },
        "counts": {
            "source_files": len(sources),
            "raw_url_lines": raw_count,
            "unique_in_scope_urls_scanned": len(urls),
            "out_of_scope_urls_skipped": len(out_of_scope),
            "matched_unique_urls": len(all_matched),
            "multi_category_urls": len(multi),
            "hosts_with_matches": len(host_totals),
            **{f"pattern_{p}": per_pattern_counts[p] for p in args.patterns},
        },
        "sources": source_counts,
        "pattern_runs": pattern_runs,
        "failed_patterns": failed_patterns,
        "top_hosts": [
            {"host": h, "total": host_totals[h], **{p: host_cats[h].get(p, 0) for p in args.patterns}}
            for h in sorted(host_totals, key=lambda x: (-host_totals[x], x))[:100]
        ],
        "files": [
            "gf_input_urls.txt", "gf_all_matches.txt", "gf_multi_category.txt",
            "gf_matches.tsv", "gf_by_host.tsv", "gf_summary.json",
            *[f"gf_{p}.txt" for p in args.patterns],
        ],
    }
    (out_dir / "gf_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    log(
        f"DONE in {summary['meta']['duration_sec']}s — {len(all_matched)} matched URL(s), "
        f"{len(multi)} in multiple categories, {len(host_totals)} host(s)"
    )
    if failed_patterns:
        log(f"patterns failed: {', '.join(failed_patterns)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
