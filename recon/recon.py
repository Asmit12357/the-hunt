#!/usr/bin/env python3
"""NASA VDP recon toolkit — passive discovery + polite, GET-only in-scope observation.

Usage:
    python3 nasa-vdp/recon.py globe.gov
    python3 nasa-vdp/recon.py nasa.gov --passive-only

Safety: only NASA VDP roots (nasa.gov, usgeo.gov, globe.gov) are accepted by default.
No fuzzing, no brute force, no POST/PUT/DELETE, no auth attempts, no exploit payloads.
Rate-limited globally; respects robots.txt for crawling; stops at public content only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from reconlib import (
    ALLOWED_ROOTS, API_PATH_RE, HTML_EXT, SENSITIVE_PARAM_RE, SKIP_EXT, RateLimiter,
    fetch, fingerprint, in_scope_host, log, normalize_subdomain, normalize_url,
    parse_html, parse_robots, parse_sitemap, passive_discovery, resolve_hosts,
    robots_allows, root_dns, should_skip_url, text_of, url_ext, url_host, url_path,
    waf_challenge, extract_refs,
)

NON_HTML_EXT = SKIP_EXT | {
    ".js", ".mjs", ".css", ".map", ".json", ".xml", ".txt", ".rss", ".atom", ".wasm",
    ".webmanifest", ".sql", ".log", ".conf", ".ini", ".env",
}
RESOURCE_PREFIXES = (
    "/wp-content/", "/wp-includes/", "/sites/default/files/", "/o/", "/documents/",
    "/media/", "/assets/", "/static/", "/images/", "/css/", "/js/", "/fonts/",
)
SEED_KEYWORDS = (
    "login", "signin", "auth", "oauth", "sso", "admin", "account", "user", "profile",
    "api", "data", "search", "query", "upload", "export", "download", "report",
    "portal", "document", "file", "register", "invite", "settings", "dashboard",
)
JS_PRIORITY_RE = re.compile(r"(app|main|bundle|config|api|env|runtime|client|vendor|swagger|index|script|search|portal|theme)", re.I)
AUTH_PATH_RE = re.compile(r"login|signin|sign-in|signup|sign-up|register|forgot|reset|password|sso|saml|oauth|openid|authorize|token|invite", re.I)
DOCS_PATH_RE = re.compile(r"swagger|openapi|api-docs|v2/api-docs|v3/api-docs|redoc|graphiql|playground", re.I)
CLOUD_REF_RE = re.compile(
    r"amazonaws\.com|blob\.core\.windows\.net|storage\.googleapis\.com|azurewebsites\.net|"
    r"cloudfront\.net|digitaloceanspaces\.com|herokuapp\.com|vercel\.app|netlify\.app", re.I
)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("._") or "file"


def save_raw(path: Path, data: bytes) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    except Exception:
        pass


def harvest_js_like(text: str, source: str, base_url: str, root: str, state: dict) -> None:
    urls, paths, maps, kw = extract_refs(text)
    found = set()
    for ref in urls:
        n = normalize_url(ref, base_url)
        if n:
            found.add(n)
    for p in paths:
        n = normalize_url(p, base_url)
        if n:
            found.add(n)
    for n in found:
        if in_scope_host(url_host(n), root):
            state["urls"].add(n)
        else:
            state["external_urls"].add(n)
    for m in maps:
        n = normalize_url(m, base_url)
        if n and in_scope_host(url_host(n), root):
            state["source_maps"].add(n)
    if kw:
        state["js_keyword_hits"].setdefault(source, set()).update(kw)


def crawl_candidate(u: str) -> bool:
    if should_skip_url(u):
        return False
    ext = url_ext(u)
    if ext and ext not in HTML_EXT:
        return False
    p = url_path(u).lower()
    if any(p.startswith(x) for x in RESOURCE_PREFIXES):
        return False
    return True


def seed_priority(u: str):
    p = url_path(u).lower()
    score = 0
    for kw in SEED_KEYWORDS:
        if kw in p:
            score -= 1
    return (score, len(u), u)


def probe_host(host, root, args, limiter, ip_map, out_dir: Path):
    rec = {"host": host, "ips": ip_map.get(host, []), "live": False}
    fr = None
    last_err = None
    for scheme in ("https", "http"):
        fr = fetch(f"{scheme}://{host}/", limiter, timeout=args.timeout, max_bytes=args.max_bytes)
        if fr.get("ok"):
            rec["scheme"] = scheme
            break
        last_err = fr.get("error")
    if not fr or not fr.get("ok"):
        rec["error"] = last_err or "request failed"
        return rec

    rec["live"] = True
    final_url = fr["final_url"]
    fh = url_host(final_url)
    rec.update({
        "status": fr["status"],
        "final_url": final_url,
        "final_host": fh,
        "in_scope_final": in_scope_host(fh, root),
        "redirect_chain": fr.get("history", []),
        "elapsed": fr.get("elapsed"),
        "content_type": fr["headers"].get("content-type", ""),
        "size": len(fr["content"]),
        "truncated": fr.get("truncated", False),
        "headers": fr["headers"],
        "cookies": fr["cookies"],
        "server": fr["headers"].get("server", ""),
        "powered_by": fr["headers"].get("x-powered-by", ""),
    })
    waf = waf_challenge(fr)
    if waf:
        rec["waf"] = waf
        return rec

    body = fr["content"]
    ct = rec["content_type"].lower()
    text = ""
    is_html = "html" in ct or (
        not ct and body.lstrip()[:15].lower().startswith((b"<!doctype", b"<html"))
    )
    internal = {"base": final_url, "links": [], "scripts": [], "inline_scripts": [], "forms": [], "resources": []}
    if is_html:
        text = text_of(body, fr["headers"])
        parsed = parse_html(text)
        base = normalize_url(parsed.get("base_href") or "", final_url) or final_url
        rec["title"] = parsed["title"]
        rec["meta"] = parsed["meta"]
        rec["forms"] = parsed["forms"]
        rec["links_sample"] = parsed["links"][:200]
        rec["scripts_sample"] = parsed["scripts"][:200]
        rec["resources_sample"] = parsed["resources"][:200]
        rec["inline_script_count"] = len(parsed["inline_scripts"])
        rec["tech"] = fingerprint(fr["headers"], text, fr["cookies"], parsed["scripts"])
        internal["base"] = base
        internal["inline_scripts"] = parsed["inline_scripts"][:60]
        internal["forms"] = parsed["forms"]
        for raw in parsed["links"]:
            n = normalize_url(raw, base)
            if n and in_scope_host(url_host(n), root):
                internal["links"].append(n)
        for raw in parsed["scripts"]:
            n = normalize_url(raw, base)
            if n:
                internal["scripts"].append(n)
        for raw in parsed["resources"]:
            n = normalize_url(raw, base)
            if n and (url_ext(n) in (".js", ".mjs")):
                internal["scripts"].append(n)
        if body and rec["status"] < 400:
            save_raw(out_dir / "raw" / "hosts" / host / "index.html", body[:1_000_000])
    else:
        rec["tech"] = fingerprint(fr["headers"], text_of(body)[:200_000], fr["cookies"], [])
        rec["preview"] = text_of(body)[:300]
    rec["_internal"] = internal

    # Standard public files only (robots, sitemap, security.txt) for reachable in-scope pages.
    if rec["in_scope_final"] and 200 <= rec["status"] < 400:
        robots_url = normalize_url("/robots.txt", final_url)
        if robots_url:
            rf = fetch(robots_url, limiter, timeout=args.timeout, max_bytes=100_000)
            robots = {"url": robots_url, "status": rf.get("status") if rf.get("ok") else None}
            if rf.get("ok") and rf["status"] == 200:
                rtxt = text_of(rf["content"])
                if "<html" not in rtxt[:500].lower():
                    parsed_robots = parse_robots(rtxt)
                    robots.update({"disallow": parsed_robots["disallow"], "sitemaps": parsed_robots["sitemaps"], "text": rtxt[:10_000]})
                    sm_candidates = parsed_robots["sitemaps"]
                else:
                    sm_candidates = []
            else:
                sm_candidates = []
            rec["robots"] = robots
            if not sm_candidates:
                sm_candidates = [normalize_url("/sitemap.xml", final_url)]
            sm_urls = set()
            fetched_sm = 0
            sm_seen = set()
            q = [s for s in sm_candidates if s]
            while q and fetched_sm < 4 and len(sm_urls) < 5000:
                sm = normalize_url(q.pop(0), final_url)
                if not sm or sm in sm_seen or not in_scope_host(url_host(sm), root):
                    continue
                sm_seen.add(sm)
                sf = fetch(sm, limiter, timeout=args.timeout, max_bytes=5_000_000)
                fetched_sm += 1
                if not sf.get("ok") or sf["status"] != 200:
                    continue
                stxt = text_of(sf["content"])
                if "<loc" not in stxt.lower():
                    continue
                for loc in parse_sitemap(stxt):
                    ln = normalize_url(loc)
                    if not ln or not in_scope_host(url_host(ln), root):
                        continue
                    if url_ext(ln) == ".xml" and len(q) < 6 and ln not in sm_seen:
                        q.append(ln)
                    else:
                        sm_urls.add(ln)
            rec["sitemaps_fetched"] = fetched_sm
            rec["sitemap_urls"] = sorted(sm_urls)[:5000]

        sec_url = normalize_url("/.well-known/security.txt", final_url)
        if sec_url:
            sf = fetch(sec_url, limiter, timeout=args.timeout, max_bytes=50_000)
            sec = {"url": sec_url, "status": sf.get("status") if sf.get("ok") else None}
            if sf.get("ok") and sf["status"] == 200:
                stxt = text_of(sf["content"])
                if "contact:" in stxt.lower():
                    sec["text"] = stxt[:3000]
            rec["security_txt"] = sec
    return rec


def build_seeds(live_records, state, skip_hosts=None):
    skip_hosts = skip_hosts or set()
    by_host = defaultdict(list)
    for rec in live_records:
        if rec["host"] in skip_hosts:
            continue
        internal = rec.get("_internal") or {}
        for u in internal.get("links", []):
            if crawl_candidate(u) and url_host(u) not in skip_hosts:
                by_host[rec["host"]].append(u)
    for u in state["sitemap_urls"]:
        if crawl_candidate(u) and url_host(u) not in skip_hosts:
            by_host[url_host(u)].append(u)
    order = []
    for h in by_host:
        uniq = sorted(set(by_host[h]), key=seed_priority)[:60]
        if uniq:
            by_host[h] = uniq
            order.append(h)
    q = deque()
    idx = {h: 0 for h in order}
    remaining = True
    while remaining:
        remaining = False
        for h in order:
            if idx[h] < len(by_host[h]):
                q.append((by_host[h][idx[h]], 1, "homepage/sitemap"))
                idx[h] += 1
                remaining = True
    return q


def crawl_site(root, args, limiter, state, live_records, robots_rules, out_dir: Path, skip_hosts=None):
    skip_hosts = set(skip_hosts or ())
    seen = set()
    queue = build_seeds(live_records, state, skip_hosts)
    fetched = 0
    robots_skipped = 0
    waf_skipped = 0
    while queue and fetched < args.max_pages:
        url, depth, source = queue.popleft()
        if url in seen:
            continue
        seen.add(url)
        h = url_host(url)
        if not in_scope_host(h, root):
            continue
        if h in skip_hosts:
            waf_skipped += 1
            continue
        if not robots_allows(url_path(url), robots_rules.get(h, [])):
            robots_skipped += 1
            continue
        fr = fetch(url, limiter, timeout=args.timeout, max_bytes=min(args.max_bytes, 1_500_000))
        fetched += 1
        rec = {"url": url, "depth": depth, "source": source}
        if not fr.get("ok"):
            rec["error"] = fr.get("error")
            state["crawl_failures"].append(rec)
            continue
        final_url = fr["final_url"]
        fh = url_host(final_url)
        rec.update({
            "status": fr["status"], "final_url": final_url,
            "content_type": fr["headers"].get("content-type", ""), "size": len(fr["content"]),
        })
        waf = waf_challenge(fr)
        if waf:
            rec["waf"] = waf
            skip_hosts.add(h)
            state["pages"].append(rec)
            continue
        if not in_scope_host(fh, root):
            rec["external_redirect"] = True
            state["external_urls"].add(final_url)
            state["pages"].append(rec)
            continue
        ct = rec["content_type"].lower()
        body = fr["content"]
        is_html = "html" in ct or (
            not ct and body.lstrip()[:15].lower().startswith((b"<!doctype", b"<html"))
        )
        if not is_html:
            rec["skipped_content_type"] = True
            state["pages"].append(rec)
            continue
        text = text_of(body, fr["headers"])
        parsed = parse_html(text)
        base = normalize_url(parsed.get("base_href") or "", final_url) or final_url
        rec.update({
            "title": parsed["title"], "links_count": len(parsed["links"]),
            "forms_count": len(parsed["forms"]), "inline_scripts_count": len(parsed["inline_scripts"]),
        })
        state["pages"].append(rec)
        if len(body) <= 600_000:
            digest = hashlib.sha1(url.encode()).hexdigest()[:12]
            save_raw(out_dir / "raw" / "pages" / fh / f"{digest}.html", body)
        for form in parsed["forms"]:
            action = normalize_url(form.get("action") or "", final_url) or final_url
            state["forms"].append({
                "page": final_url, "action": action, "method": form.get("method", "get"),
                "inputs": form.get("inputs", []),
            })
        js_refs = list(parsed["scripts"])
        for r in parsed["resources"]:
            if url_ext(r) in (".js", ".mjs"):
                js_refs.append(r)
        for raw_s in js_refs:
            n = normalize_url(raw_s, base)
            if not n:
                continue
            if in_scope_host(url_host(n), root):
                state["script_urls"].add(n)
            else:
                state["external_scripts"].add(n)
        for inline in parsed["inline_scripts"]:
            if inline.strip():
                harvest_js_like(inline, final_url + "#inline", base, root, state)
        for raw_l in parsed["links"]:
            n = normalize_url(raw_l, base)
            if not n:
                continue
            if not in_scope_host(url_host(n), root):
                state["external_urls"].add(n)
                continue
            state["urls"].add(n)
            if (depth < args.max_depth and crawl_candidate(n) and n not in seen
                    and robots_allows(url_path(n), robots_rules.get(url_host(n), []))):
                queue.append((n, depth + 1, "crawl"))
    state["crawl_stats"] = {
        "pages_fetched": fetched,
        "robots_skipped": robots_skipped,
        "waf_hosts_skipped": waf_skipped,
        "seed_queue_remaining": len(queue),
    }


def fetch_js(root, args, limiter, state, out_dir: Path):
    def key(u):
        fn = url_path(u).lower().rsplit("/", 1)[-1]
        return (0 if in_scope_host(url_host(u), root) else 1, 0 if JS_PRIORITY_RE.search(fn) else 1, len(u), u)

    candidates = [u for u in sorted(state["script_urls"], key=key) if in_scope_host(url_host(u), root)][:args.max_js]
    for u in candidates:
        fr = fetch(u, limiter, timeout=args.timeout, max_bytes=min(args.max_bytes, 1_500_000))
        rec = {"url": u, "host": url_host(u)}
        if not fr.get("ok"):
            rec["error"] = fr.get("error")
            state["js_records"].append(rec)
            continue
        final_url = fr["final_url"]
        rec.update({
            "status": fr["status"], "final_url": final_url,
            "content_type": fr["headers"].get("content-type", ""), "size": len(fr["content"]),
        })
        state["js_records"].append(rec)
        if fr["status"] != 200 or not fr["content"]:
            continue
        fh = url_host(final_url)
        if not in_scope_host(fh, root):
            continue
        body = fr["content"]
        rec["sha256_prefix"] = hashlib.sha256(body).hexdigest()[:16]
        name = safe_name(url_path(final_url).rsplit("/", 1)[-1] or "index.js")[:60]
        fname = f"{hashlib.sha1(final_url.encode()).hexdigest()[:8]}_{name}"
        if not fname.endswith((".js", ".mjs")):
            fname += ".js"
        save_raw(out_dir / "raw" / "js" / fh / fname, body)
        rec["raw_file"] = f"raw/js/{fh}/{fname}"
        harvest_js_like(text_of(body, fr["headers"]), final_url, final_url, root, state)

def fetch_api_docs(root, args, limiter, state, out_dir: Path):
    """Fetch discovered public Swagger/OpenAPI specs (GET only) and extract documented endpoints."""
    def is_doc_url(u):
        p = url_path(u).lower()
        return bool(DOCS_PATH_RE.search(p) or "api-docs" in p or "swagger-resources" in p or "openapi.json" in p)

    candidates = []
    seen = set()
    for u in sorted(state["urls"]):
        if is_doc_url(u) and u not in seen and in_scope_host(url_host(u), root):
            seen.add(u)
            candidates.append(u)

    fetched = 0
    while candidates and fetched < 12:
        u = candidates.pop(0)
        fr = fetch(u, limiter, timeout=args.timeout, max_bytes=3_000_000)
        fetched += 1
        rec = {"url": u}
        if not fr.get("ok"):
            rec["error"] = fr.get("error")
            state["api_docs"].append(rec)
            continue
        final_url = fr["final_url"]
        rec.update({"status": fr["status"], "content_type": fr["headers"].get("content-type", "")})
        if fr["status"] != 200:
            state["api_docs"].append(rec)
            continue
        body = fr["content"]
        ct = rec["content_type"].lower()
        if "json" not in ct and body.lstrip()[:1] not in (b"{", b"["):
            state["api_docs"].append(rec)
            continue
        try:
            doc = json.loads(body)
        except Exception as e:
            rec["error"] = f"JSON parse: {e}"
            state["api_docs"].append(rec)
            continue
        host = url_host(final_url)
        name = safe_name(url_path(final_url).rsplit("/", 1)[-1] or "doc")[:40]
        fname = f"{hashlib.sha1(u.encode()).hexdigest()[:8]}_{name}"
        if not fname.endswith(".json"):
            fname += ".json"
        save_raw(out_dir / "raw" / "docs" / host / fname, body)
        rec["raw_file"] = f"raw/docs/{host}/{fname}"
        if isinstance(doc, list):
            rec.update({"type": "json_list", "items": len(doc)})
            state["api_docs"].append(rec)
            continue
        if isinstance(doc, dict) and isinstance(doc.get("paths"), dict):
            info = doc.get("info") or {}
            rec.update({
                "type": "swagger",
                "title": info.get("title"),
                "api_version": info.get("version"),
                "base_path": doc.get("basePath") or "/",
                "paths_count": len(doc["paths"]),
            })
            for path, methods in doc["paths"].items():
                if not isinstance(methods, dict):
                    continue
                full = normalize_url(path, final_url)
                if not full or not in_scope_host(url_host(full), root):
                    continue
                state["urls"].add(full)
                shared = methods.get("parameters") if isinstance(methods.get("parameters"), list) else []
                for method, op in methods.items():
                    if method.lower() not in ("get", "post", "put", "delete", "patch", "head", "options"):
                        continue
                    if not isinstance(op, dict):
                        continue
                    params = []
                    for p in list(shared) + list(op.get("parameters") or []):
                        if isinstance(p, dict) and p.get("name"):
                            params.append(str(p["name"]))
                    state["api_doc_endpoints"].append({
                        "url": full, "method": method.upper(),
                        "summary": str(op.get("summary") or "")[:300],
                        "operation_id": op.get("operationId"),
                        "parameters": sorted(set(params)),
                    })
            state["api_docs"].append(rec)
            continue
        rec.update({"type": "json", "top_keys": list(doc.keys())[:20] if isinstance(doc, dict) else []})
        state["api_docs"].append(rec)


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def clean_host(r: dict) -> dict:
    out = {}
    for k, v in r.items():
        if k.startswith("_"):
            continue
        if k == "sitemap_urls" and isinstance(v, list):
            out[k] = v[:500]
        else:
            out[k] = v
    return out


def build_outputs(root, args, passive, probe_records, state, ip_map, out_dir: Path, started_iso: str):
    hosts = sorted(passive["hosts"])
    live_records = sorted([r for r in probe_records if r.get("live")], key=lambda r: r["host"])
    dead = sorted(
        [{"host": r["host"], "ips": r.get("ips", []), "error": r.get("error", "")} for r in probe_records if not r.get("live")],
        key=lambda r: r["host"],
    )
    tech_counter = Counter()
    for r in live_records:
        for t in r.get("tech", []):
            tech_counter[t] += 1

    urls_sorted = sorted(state["urls"])
    external_sorted = sorted(state["external_urls"])

    # ---- plain files
    write_text(out_dir / "subdomains.txt", "\n".join(hosts) + ("\n" if hosts else ""))
    tsv = ["host\tstatus\ttitle\tserver\ttech\tfinal_url"]
    for r in live_records:
        row = [
            r["host"], str(r.get("status", "")),
            (r.get("title") or "").replace("\t", " ").replace("\n", " "),
            (r.get("server") or "").replace("\t", " "),
            ", ".join(r.get("tech", [])).replace("\t", " "),
            r.get("final_url", ""),
        ]
        tsv.append("\t".join(row))
    write_text(out_dir / "hosts_live.tsv", "\n".join(tsv) + "\n")
    write_text(out_dir / "dead_hosts.txt", "".join(f"{d['host']}\t{d.get('error', '')}\n" for d in dead))
    write_text(out_dir / "urls.txt", "\n".join(urls_sorted) + ("\n" if urls_sorted else ""))
    write_text(out_dir / "external_urls.txt", "\n".join(external_sorted[:10000]) + ("\n" if external_sorted else ""))
    write_text(out_dir / "sitemap_urls.txt", "\n".join(sorted(state["sitemap_urls"])) + ("\n" if state["sitemap_urls"] else ""))
    write_text(out_dir / "source_maps.txt", "\n".join(sorted(state["source_maps"])) + ("\n" if state["source_maps"] else ""))
    write_text(out_dir / "js_files.txt", "\n".join(
        ["in_scope\t" + u for u in sorted(state["script_urls"])]
        + ["external\t" + u for u in sorted(state["external_scripts"])]
    ) + ("\n" if state["script_urls"] or state["external_scripts"] else ""))
    kw_hits_map = {src: sorted(kws) for src, kws in state["js_keyword_hits"].items() if kws}
    write_text(out_dir / "js_interesting.txt", "\n".join(
        f"{', '.join(kws)}\t{src}" for src, kws in sorted(kw_hits_map.items())
    ) + ("\n" if kw_hits_map else ""))

    # ---- parameters / forms
    param_counts = Counter()
    param_samples = defaultdict(list)
    for u in urls_sorted:
        try:
            q = urlsplit(u).query
        except ValueError:
            continue
        if not q:
            continue
        for name in parse_qs(q, keep_blank_values=True):
            param_counts[name] += 1
            if len(param_samples[name]) < 5:
                param_samples[name].append(u)
    forms = state["forms"]
    for f in forms:
        for inp in f.get("inputs", []):
            nm = (inp.get("name") or "").strip()
            if not nm:
                continue
            param_counts[nm] += 1
            if len(param_samples[nm]) < 5:
                param_samples[nm].append(f.get("action") or f.get("page") or "")
    for ep in state["api_doc_endpoints"]:
        for nm in ep.get("parameters", []):
            if not nm:
                continue
            param_counts[nm] += 1
            if len(param_samples[nm]) < 5:
                param_samples[nm].append(f"{ep['method']} {ep['url']}")
    param_rows = sorted(param_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    write_text(out_dir / "parameters.txt", "".join(
        f"{name}\t{count}\t{(param_samples[name][0] if param_samples[name] else '')}\n"
        for name, count in param_rows
    ))
    params_json = {name: {"count": count, "samples": param_samples[name]} for name, count in param_rows}
    write_text(out_dir / "parameters.json", json.dumps(params_json, indent=2))
    write_text(out_dir / "forms.json", json.dumps(forms, indent=2))

    # ---- endpoints
    def endpoint_score(u: str) -> int:
        path = url_path(u)
        score = 0
        if API_PATH_RE.search(path):
            score += 3
        try:
            if urlsplit(u).query:
                score += 1
        except ValueError:
            pass
        low = path.lower()
        for kw in ("login", "signin", "auth", "admin", "account", "user", "upload", "download",
                   "export", "import", "file", "debug", "actuator", "swagger", "openapi",
                   "jsonws", "graphql", "api", "token", "redirect", "callback", "proxy"):
            if kw in low:
                score += 1
        if re.search(r"\.(json|xml|do|action|jsp|php|aspx?)(\?|$)", low):
            score += 2
        return score

    scored = []
    for u in urls_sorted:
        s = endpoint_score(u)
        if s > 0:
            scored.append((s, u))
    scored.sort(key=lambda x: (-x[0], x[1]))
    write_text(out_dir / "endpoints_interesting.txt", "".join(f"{s}\t{u}\n" for s, u in scored))
    api_like = sorted(u for u in urls_sorted if API_PATH_RE.search(url_path(u)))
    write_text(out_dir / "api_endpoints.txt", "\n".join(api_like) + ("\n" if api_like else ""))
    doc_eps = state["api_doc_endpoints"]
    write_text(out_dir / "api_docs_paths.txt", "".join(
        f"{e['method']}\t{e['url']}\t{','.join(e.get('parameters', []))}\t{e.get('summary', '')}\n" for e in doc_eps
    ))
    auth_urls = sorted(u for u in urls_sorted if AUTH_PATH_RE.search(url_path(u)))
    write_text(out_dir / "auth_endpoints.txt", "\n".join(auth_urls) + ("\n" if auth_urls else ""))

    # ---- leads (hypotheses only)
    def label_prefix(h: str) -> str:
        return h[: -(len(root) + 1)] if h.endswith("." + root) else ""

    nonprod = sorted(
        h for h in hosts
        if re.search(r"dev|staging|stage|test|qa|uat|beta|demo|sandbox", label_prefix(h), re.I)
        or re.match(r"^new\d*(\.|$)", label_prefix(h), re.I)
    )
    auth_gated = sorted(r["host"] for r in live_records if r.get("status") in (401, 403) and not r.get("waf"))
    waf_hosts = [
        {"host": r["host"], "waf": r.get("waf"), "status": r.get("status")}
        for r in live_records if r.get("waf")
    ]
    liferay_hosts = sorted(r["host"] for r in live_records if any(t.startswith("Liferay") for t in r.get("tech", [])))
    swagger_hosts = sorted(r["host"] for r in live_records if any(t.startswith("Swagger") for t in r.get("tech", [])))
    api_docs = sorted({u for u in urls_sorted if DOCS_PATH_RE.search(url_path(u))} | {u for u in state["source_maps"] if DOCS_PATH_RE.search(u)})
    login_forms = []
    seen_forms = set()
    for f in forms:
        names = {(i.get("name") or "").lower() for i in f.get("inputs", []) if i.get("name")}
        types = {(i.get("type") or "").lower() for i in f.get("inputs", [])}
        action = f.get("action") or ""
        if "password" in types or AUTH_PATH_RE.search(action or "") or any(n in names for n in ("password", "passwd", "pwd")):
            key = (f.get("page"), action, tuple(sorted(names)))
            if key not in seen_forms:
                seen_forms.add(key)
                login_forms.append({
                    "page": f.get("page"), "action": action, "method": f.get("method"),
                    "input_names": sorted(names),
                })
    ext_redirects = [
        {"host": r["host"], "status": r.get("status"), "final_url": r.get("final_url")}
        for r in live_records if r.get("final_host") and not r.get("in_scope_final")
    ]
    cloud_refs = sorted({
        u for u in list(state["urls"]) + external_sorted if CLOUD_REF_RE.search(u)
    })[:200]
    write_text(out_dir / "cloud_refs.txt", "\n".join(cloud_refs) + ("\n" if cloud_refs else ""))
    kw_counter = Counter()
    for kws in kw_hits_map.values():
        for k in kws:
            kw_counter[k] += 1
    js_kw_summary = [
        {"keyword": k, "count": c, "examples": [s for s, kws in kw_hits_map.items() if k in kws][:3]}
        for k, c in kw_counter.most_common(50)
    ]
    interesting_params = [
        {"name": name, "count": count, "samples": param_samples[name][:3]}
        for name, count in param_rows if SENSITIVE_PARAM_RE.match(name)
    ][:100]
    api_specs = [
        {"url": d.get("url"), "title": d.get("title"), "api_version": d.get("api_version"),
         "paths_count": d.get("paths_count"), "raw_file": d.get("raw_file")}
        for d in state["api_docs"] if d.get("type") == "swagger"
    ]
    leads = {
        "api_specs": api_specs,
        "api_doc_endpoints": doc_eps[:400],
        "nonprod_named_hosts": nonprod,
        "auth_gated_hosts": auth_gated,
        "waf_challenged_hosts": waf_hosts,
        "liferay_hosts": liferay_hosts,
        "swagger_hosts": swagger_hosts,
        "api_docs_urls": api_docs[:100],
        "auth_urls": auth_urls[:200],
        "auth_url_count": len(auth_urls),
        "source_maps": sorted(state["source_maps"])[:200],
        "source_map_count": len(state["source_maps"]),
        "js_keywords": js_kw_summary,
        "cloud_refs": cloud_refs,
        "external_redirects": ext_redirects[:100],
        "interesting_parameters": interesting_params,
        "login_forms": login_forms[:100],
        "top_endpoints": [{"score": s, "url": u} for s, u in scored[:100]],
        "api_like_url_count": len(api_like),
        "interesting_endpoint_count": len(scored),
    }

    js_fetched = sum(1 for j in state["js_records"] if j.get("status") == 200 and not j.get("error"))
    counts = {
        "subdomains_discovered": len(hosts),
        "hosts_with_dns": sum(1 for h in hosts if ip_map.get(h)),
        "hosts_probed": len(probe_records),
        "hosts_live": len(live_records),
        "passive_urls": len(passive["urls"]),
        "urls_total": len(urls_sorted),
        "external_urls": len(external_sorted),
        "sitemap_urls": len(state["sitemap_urls"]),
        "crawl_pages": len(state["pages"]),
        "forms": len(forms),
        "js_in_scope_urls": len(state["script_urls"]),
        "js_external_urls": len(state["external_scripts"]),
        "js_fetched": js_fetched,
        "interesting_endpoints": len(scored),
        "api_like_urls": len(api_like),
        "api_doc_specs": len(api_specs),
        "api_doc_endpoints": len(doc_eps),
        "parameters_unique": len(param_rows),
        "source_maps": len(state["source_maps"]),
        "failed_passive_sources": sum(1 for v in passive["sources"].values() if v.get("error")),
    }
    failures = {
        "passive": {k: v.get("error") for k, v in passive["sources"].items() if v.get("error")},
        "crawl": state["crawl_failures"][:100],
    }
    summary = {
        "meta": {
            "target": root,
            "generated_at": now_iso(),
            "started_at": started_iso,
            "duration_sec": state.get("duration_sec"),
            "mode": "passive-only" if args.passive_only else "passive+active",
            "scope": f"{root} and subdomains",
            "tool": "nasa-vdp/recon.py",
            "limits": {
                "max_hosts": args.max_hosts, "max_pages": args.max_pages, "max_depth": args.max_depth,
                "max_js": args.max_js, "max_commoncrawl": args.max_commoncrawl,
                "max_wayback": args.max_wayback, "certspotter_pages": args.certspotter_pages,
                "delay_sec": args.delay, "timeout_sec": args.timeout, "skip_dns": bool(args.skip_dns),
            },
            "rules": "NASA Bugcrowd VDP: GET-only observation, no fuzzing/exploitation, no automated-scan reports.",
        },
        "counts": counts,
        "passive": {"sources": passive["sources"], "dns": passive["dns"]},
        "tech": dict(tech_counter.most_common()),
        "hosts_live": [clean_host(r) for r in live_records],
        "hosts_dead": dead,
        "pages": state["pages"][:500],
        "js": state["js_records"][:500],
        "forms": forms[:1000],
        "parameters": params_json,
        "api_docs": state["api_docs"],
        "api_doc_endpoints": doc_eps[:1000],
        "leads": leads,
        "crawl_stats": state["crawl_stats"],
        "failures": failures,
        "files": [
            "subdomains.txt", "hosts_live.tsv", "dead_hosts.txt", "urls.txt",
            "external_urls.txt", "sitemap_urls.txt", "endpoints_interesting.txt",
            "api_endpoints.txt", "api_docs_paths.txt", "auth_endpoints.txt", "parameters.txt", "parameters.json",
            "forms.json", "js_files.txt", "js_interesting.txt", "source_maps.txt",
            "cloud_refs.txt", "summary.json", "report.md", "raw/",
        ],
    }
    write_text(out_dir / "summary.json", json.dumps(summary, indent=2))
    write_text(out_dir / "passive_sources.json", json.dumps(passive["sources"], indent=2, default=str))
    write_text(out_dir / "report.md", render_report(summary))
    return summary

def render_report(summary: dict) -> str:
    m = summary["meta"]
    c = summary["counts"]
    sources = summary["passive"]["sources"]
    dns = summary["passive"]["dns"]
    leads = summary["leads"]
    lines = []
    a = lines.append
    a(f"# NASA VDP recon — {m['target']}\n")
    a(f"- Generated: {m['generated_at']}")
    a(f"- Mode: {m['mode']} (duration {m.get('duration_sec')}s)")
    a(f"- Scope: `{m['scope']}`")
    a("- Purpose: manual vulnerability research under NASA's Bugcrowd VDP. Passive data plus gentle GET-only observation.")
    a("- **Everything in the Leads section is a hypothesis, not a confirmed vulnerability.** Validate manually.\n")

    a("## Snapshot\n")
    for key, label in [
        ("subdomains_discovered", "Subdomains discovered"),
        ("hosts_with_dns", "Hosts with DNS records"),
        ("hosts_probed", "Hosts probed"),
        ("hosts_live", "Live hosts"),
        ("passive_urls", "URLs from passive sources"),
        ("urls_total", "Total in-scope URLs captured"),
        ("sitemap_urls", "Sitemap URLs"),
        ("crawl_pages", "Crawl page records"),
        ("js_in_scope_urls", "In-scope JS URLs seen"),
        ("js_fetched", "JS files fetched and analyzed"),
        ("forms", "Forms captured"),
        ("parameters_unique", "Unique parameter names"),
        ("interesting_endpoints", "Interesting endpoints"),
        ("api_like_urls", "API-like URLs"),
        ("api_doc_specs", "API specs fetched (Swagger/OpenAPI)"),
        ("api_doc_endpoints", "Documented API endpoints"),
        ("source_maps", "Source map references"),
    ]:
        a(f"- **{label}:** {c.get(key, 0)}")
    a("")

    a("## Passive sources\n")
    a("| Source | Hosts found | URLs found | Notes |")
    a("|---|---:|---:|---|")
    for name, meta in sources.items():
        notes = meta.get("error") or ""
        if not notes and meta.get("certs") is not None:
            notes = f"{meta.get('certs')} certs across {meta.get('pages', 0)} page(s)"
        if not notes and name == "commoncrawl" and meta.get("index"):
            notes = meta["index"]
        a(f"| {name} | {meta.get('hosts_found', 0)} | {meta.get('urls_found', 0)} | {str(notes).replace('|', '/')[:100]} |")
    a("")
    if dns and "error" not in dns:
        a("## Root DNS\n")
        for t, vals in dns.items():
            a(f"- **{t}:** {', '.join(str(v) for v in vals)[:600]}")
        a("")

    a("## Live hosts\n")
    live = summary["hosts_live"]
    if live:
        a("| Host | Status | Title | Server | Tech | Final URL |")
        a("|---|---:|---|---|---|---|")
        for r in live[:120]:
            title = (r.get("title") or "").replace("|", "/").replace("\n", " ")[:60]
            tech = ", ".join(r.get("tech", []))[:100].replace("|", "/")
            server = (r.get("server") or "").replace("|", "/")[:40]
            final = (r.get("final_url") or "").replace("|", "/")
            a(f"| {r['host']} | {r.get('status', '')} | {title} | {server} | {tech} | {final} |")
        a("")
    else:
        a("_No live-host probing in this run (passive-only)._\n")

    if summary.get("tech"):
        a("## Technology fingerprints (live hosts)\n")
        for t, n in summary["tech"].items():
            a(f"- {t}: {n} host(s)")
        a("")

    a("## Leads to review manually (not findings)\n")
    if leads.get("nonprod_named_hosts"):
        a("### Non-production-looking hostnames\n")
        for h in leads["nonprod_named_hosts"]:
            a(f"- `{h}`")
        a("")
    if leads.get("swagger_hosts") or leads.get("api_docs_urls") or leads.get("api_specs"):
        a("### API docs / Swagger / OpenAPI\n")
        for h in leads.get("swagger_hosts", []):
            a(f"- Swagger UI detected on `{h}`")
        for spec in leads.get("api_specs", []):
            extra = f" (saved: `{spec['raw_file']}`)" if spec.get("raw_file") else ""
            a(f"- Spec: **{spec.get('title')}** v{spec.get('api_version')} — {spec.get('paths_count')} paths — `{spec.get('url')}`{extra}")
        for u in leads.get("api_docs_urls", [])[:20]:
            a(f"- `{u}`")
        if leads.get("api_doc_endpoints"):
            a("\nDocumented endpoints from fetched public specs (not tested):\n")
            a("| Method | URL | Parameters | Summary |")
            a("|---|---|---|---|")
            for ep in leads["api_doc_endpoints"][:80]:
                url = str(ep.get("url", "")).replace("|", "/")
                params = ", ".join(ep.get("parameters", []))[:90].replace("|", "/")
                summ = str(ep.get("summary", "")).replace("|", "/").replace("\n", " ")[:120]
                a(f"| {ep.get('method')} | {url} | {params} | {summ} |")
            a("")
        a("")
    if leads.get("liferay_hosts"):
        a("### Liferay hosts\n")
        for h in leads["liferay_hosts"]:
            a(f"- `{h}`")
        a("- Liferay portals commonly expose JSON web services (`/api/jsonws`), login portlets, and version metadata. Review manually; no automated scanning.")
        a("")
    if leads.get("auth_gated_hosts"):
        a("### Auth-gated hosts (401/403, no WAF challenge)\n")
        for h in leads["auth_gated_hosts"]:
            a(f"- `{h}`")
        a("")
    if leads.get("waf_challenged_hosts"):
        a("### WAF-challenged hosts\n")
        for w in leads["waf_challenged_hosts"]:
            a(f"- `{w['host']}` — {w.get('waf')} (HTTP {w.get('status')})")
        a("")
    if leads.get("login_forms"):
        a("### Login/auth forms\n")
        for f in leads["login_forms"][:30]:
            a(f"- `{f['action']}` (page `{f['page']}`, method `{f['method']}`, fields: {', '.join(f['input_names'])[:120]})")
        a("")
    if leads.get("auth_urls"):
        a(f"### Auth-related URLs (showing {min(len(leads['auth_urls']), 40)} of {leads.get('auth_url_count', len(leads['auth_urls']))})\n")
        for u in leads["auth_urls"][:40]:
            a(f"- `{u}`")
        a("")
    if leads.get("source_maps"):
        a(f"### Source map references ({leads.get('source_map_count', len(leads['source_maps']))})\n")
        for u in leads["source_maps"][:40]:
            a(f"- `{u}`")
        a("")
    if leads.get("js_keywords"):
        a("### Client-side keyword hits in JS (identifier names only, values not extracted)\n")
        for item in leads["js_keywords"][:20]:
            ex = ", ".join(item["examples"][:2])[:250]
            a(f"- `{item['keyword']}` — mentioned in {item['count']} JS/inline source(s); e.g. {ex}")
        a("")
    if leads.get("cloud_refs"):
        a("### Cloud / third-party references (do not test out-of-scope services)\n")
        for u in leads["cloud_refs"][:40]:
            a(f"- `{u}`")
        a("")
    if leads.get("external_redirects"):
        a("### External redirects from live in-scope hosts\n")
        for r in leads["external_redirects"]:
            a(f"- `{r['host']}` → `{r['final_url']}` (HTTP {r.get('status')})")
        a("")
    if leads.get("interesting_parameters"):
        a("### Interesting parameter names\n")
        a("| Parameter | Count | Example |")
        a("|---|---:|---|")
        for p in leads["interesting_parameters"][:50]:
            ex = (p["samples"][0] if p["samples"] else "").replace("|", "/")
            a(f"| {p['name']} | {p['count']} | {ex[:140]} |")
        a("")
    if leads.get("top_endpoints"):
        a("### Top interesting endpoints (ranked by keyword/query score)\n")
        for item in leads["top_endpoints"][:60]:
            a(f"- `{item['url']}` (score {item['score']})")
        a("")
    if leads.get("api_like_url_count"):
        a(f"- API-like URL count: {leads['api_like_url_count']} (full list in `api_endpoints.txt`)")
        a("")

    a("## Crawl coverage\n")
    a(f"- Pages fetched during crawl: {c.get('crawl_pages', 0)} (plus homepage probes)")
    a(f"- JS files fetched: {c.get('js_fetched', 0)} of {c.get('js_in_scope_urls', 0)} in-scope script URLs")
    a(f"- Sitemap URLs collected: {c.get('sitemap_urls', 0)}")
    a(f"- Forms captured: {c.get('forms', 0)}")
    cs = summary.get("crawl_stats") or {}
    if cs:
        a(
            f"- Robots-skipped crawl URLs: {cs.get('robots_skipped', 0)}; "
            f"WAF-host-skipped: {cs.get('waf_hosts_skipped', 0)}; "
            f"seed queue remaining: {cs.get('seed_queue_remaining', 0)}"
        )
    fails = summary.get("failures") or {}
    if fails.get("passive"):
        a("- Passive source issues: " + "; ".join(f"{k}: {v}" for k, v in fails["passive"].items()))
    a("")

    a("## Rules reminder\n")
    a("- Only `nasa.gov`, `usgeo.gov`, `globe.gov` and their subdomains are in scope (verify the live Bugcrowd scope table before every session).")
    a("- No DoS/rate-limit/spam, no social engineering, no scan-only reports, no missing-header/TLS/version-disclosure reports, no `/wp-json/wp/v2/users`, no `xmlrpc.php`.")
    a("- Validate each lead manually. Stop immediately if sensitive data appears; report only through Bugcrowd and keep findings confidential per program terms.")
    a("- Out-of-scope links/cloud services referenced above are listed for awareness only and must not be tested.")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Polite recon for NASA Bugcrowd VDP targets")
    parser.add_argument("domain", help="root domain in scope: nasa.gov, usgeo.gov, or globe.gov")
    parser.add_argument("--out", default=None)
    parser.add_argument("--passive-only", action="store_true")
    parser.add_argument("--unsafe-any-domain", action="store_true", help="bypass NASA VDP root allowlist (only with independent authorization)")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--delay", type=float, default=0.4, help="global minimum seconds between outbound requests")
    parser.add_argument("--timeout", type=float, default=12)
    parser.add_argument("--max-bytes", type=int, default=2_000_000)
    parser.add_argument("--max-hosts", type=int, default=250)
    parser.add_argument("--max-pages", type=int, default=150)
    parser.add_argument("--max-depth", type=int, default=2)
    parser.add_argument("--max-js", type=int, default=40)
    parser.add_argument("--max-commoncrawl", type=int, default=3000)
    parser.add_argument("--max-wayback", type=int, default=3000)
    parser.add_argument("--certspotter-pages", type=int, default=10)
    parser.add_argument("--no-wayback", action="store_true")
    parser.add_argument("--skip-dns", action="store_true")
    args = parser.parse_args(argv)

    root = re.sub(r"^https?://", "", args.domain.strip().lower()).split("/")[0].strip(".")
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", root):
        parser.error("invalid domain")
    if root not in ALLOWED_ROOTS and not args.unsafe_any_domain:
        parser.error(
            f"{root} is not in the NASA VDP root allowlist {sorted(ALLOWED_ROOTS)}; "
            "use --unsafe-any-domain only with separate authorization"
        )

    out_dir = Path(args.out).expanduser().resolve() if args.out else Path(__file__).resolve().parent / "output" / root
    out_dir.mkdir(parents=True, exist_ok=True)
    args.out_dir = out_dir
    limiter = RateLimiter(args.delay)
    started_ts = time.time()
    started_iso = now_iso()
    log(f"target={root} mode={'passive-only' if args.passive_only else 'passive+active'} out={out_dir}")

    passive = passive_discovery(root, args, limiter)
    state = {
        "urls": set(passive["urls"]),
        "external_urls": set(passive.get("external_urls", set())),
        "source_maps": set(),
        "js_keyword_hits": {},
        "script_urls": set(),
        "external_scripts": set(),
        "sitemap_urls": set(),
        "forms": [],
        "pages": [],
        "js_records": [],
        "api_docs": [],
        "api_doc_endpoints": [],
        "crawl_failures": [],
        "crawl_stats": {},
    }
    hosts = sorted(passive["hosts"])
    log(f"passive discovery: {len(hosts)} unique in-scope subdomains, {len(state['urls'])} URLs")

    probe_records = []
    ip_map = {}
    if not args.passive_only:
        if args.skip_dns:
            log("skipping DNS resolution (--skip-dns)")
        else:
            log("resolving discovered hosts ...")
            ip_map = resolve_hosts(hosts)
            log(f"resolved {sum(1 for h in hosts if ip_map.get(h))}/{len(hosts)} hosts")

        def host_sort_key(h):
            score = 0
            if h in (root, "www." + root):
                score -= 100
            if re.search(r"(^|\.)(api|app|portal|admin|data|search|datasearch|observer|training|assets|blog|help|login|auth|dev|staging|test|new)(\.|$)", h):
                score -= 50
            return (score, len(h), h)

        probe_hosts = sorted(hosts, key=host_sort_key)[:args.max_hosts]
        log(f"probing {len(probe_hosts)} hosts (workers={args.workers}, delay={args.delay}s) ...")
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = {ex.submit(probe_host, h, root, args, limiter, ip_map, out_dir): h for h in probe_hosts}
            done_count = 0
            for f in as_completed(futs):
                h = futs[f]
                done_count += 1
                try:
                    rec = f.result()
                except Exception as e:
                    rec = {"host": h, "ips": ip_map.get(h, []), "live": False, "error": f"{type(e).__name__}: {e}"}
                probe_records.append(rec)
                if done_count % 10 == 0 or done_count == len(futs):
                    live_n = sum(1 for r in probe_records if r.get("live"))
                    log(f"  probed {done_count}/{len(futs)} hosts (live so far: {live_n})")

        live_records = sorted([r for r in probe_records if r.get("live")], key=lambda r: r["host"])
        log(f"live hosts: {len(live_records)}; harvesting homepages ...")
        robots_rules = {}
        for rec in live_records:
            internal = rec.get("_internal") or {}
            final_url = rec.get("final_url") or ""
            if rec.get("in_scope_final") and final_url:
                state["urls"].add(final_url)
            if rec.get("robots"):
                dis = rec["robots"].get("disallow", []) or []
                robots_rules[rec["host"]] = dis
                if rec.get("final_host"):
                    robots_rules[rec["final_host"]] = dis
            for sm in rec.get("sitemap_urls") or []:
                state["sitemap_urls"].add(sm)
                state["urls"].add(sm)
            base = internal.get("base") or final_url
            for u in internal.get("links", []):
                if in_scope_host(url_host(u), root):
                    state["urls"].add(u)
                else:
                    state["external_urls"].add(u)
            for u in internal.get("scripts", []):
                if in_scope_host(url_host(u), root):
                    state["script_urls"].add(u)
                else:
                    state["external_scripts"].add(u)
            for inline in internal.get("inline_scripts", []):
                if inline.strip():
                    harvest_js_like(inline, final_url + "#inline", base, root, state)

        waf_skip = set()
        for rec in live_records:
            if rec.get("waf"):
                waf_skip.add(rec["host"])
                if rec.get("final_host"):
                    waf_skip.add(rec["final_host"])
        log(f"crawling up to {args.max_pages} pages (skipping {len(waf_skip)} WAF-challenged hosts) ...")
        crawl_site(root, args, limiter, state, live_records, robots_rules, out_dir, skip_hosts=waf_skip)
        log(f"crawl done: {len(state['pages'])} page records; fetching up to {args.max_js} JS files ...")
        fetch_js(root, args, limiter, state, out_dir)
        log(f"JS done: {sum(1 for j in state['js_records'] if j.get('status') == 200)} fetched")
        log("fetching discovered API specs ...")
        fetch_api_docs(root, args, limiter, state, out_dir)
        log(f"API docs: {len(state['api_docs'])} docs, {len(state['api_doc_endpoints'])} documented endpoints")

    state["duration_sec"] = round(time.time() - started_ts, 1)
    summary = build_outputs(root, args, passive, probe_records, state, ip_map, out_dir, started_iso)
    log(f"DONE in {state['duration_sec']}s — files in {out_dir}")
    log(
        f"  hosts: {summary['counts']['hosts_live']} live / {summary['counts']['subdomains_discovered']} discovered; "
        f"urls: {summary['counts']['urls_total']}; pages: {summary['counts']['crawl_pages']}; "
        f"js: {summary['counts']['js_fetched']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
