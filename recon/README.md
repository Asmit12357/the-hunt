# NASA VDP recon toolkit

Polite reconnaissance for the **NASA Vulnerability Disclosure Program on Bugcrowd**
(<https://bugcrowd.com/nasa-vdp>). Built for manual research against `globe.gov`,
`nasa.gov`, and `usgeo.gov` (plus their subdomains).

> **Not an exploitation scanner.** It performs passive discovery and low-rate, GET-only
> observation. Optional external stages are available: Subfinder (passive hostnames),
> httpx (probing), nuclei (restricted to the non-intrusive info/tech-detect template),
> and an AuthSlicer-style header check on baseline 401/403 hosts. It does not fuzz,
> brute-force, authenticate, submit forms, or send exploit payloads. Everything in the
> output is a lead for manual review, not a finding.

## Files

| File | Purpose |
|---|---|
| `reconlib.py` | Polite HTTP client, scope checks, passive sources, HTML/JS parsing, tech fingerprinting |
| `recon.py` | CLI: probing, robots/sitemaps, crawl, JS analysis, Swagger/OpenAPI doc parsing, optional external tools, reports |
| `wayback_subs.py` | Standalone per-subdomain Wayback/CDX harvesting for archived URLs, cached pages, parameters, and endpoints |
| `httpx_filter_401_403.py` | Probes a host list with httpx and splits responses into 401/403 auth-gated candidates |
| `gf_url_filter.py` | Offline filter for cached URLs/endpoints using `gf` patterns for IDOR, sensitive data, tokens, and admin panels |
| `gf_patterns/` | Bundled tomnomnom/gf pattern files copied into `~/.gf` (or `~/.config/gf`) |
| `setup_external_tools.sh` | Installs Subfinder, httpx, nuclei (+ tech template), waybackurls, and gf (when Go is available) into `~/.local/bin`; copies gf patterns; fetches AuthSlicer for reference |
| `output/<domain>/` | Results for each target (`summary.json`, `report.md`, lists, `raw/`) |

## Usage

```bash
# Install optional external tools once
bash recon/setup_external_tools.sh

# Full run with all optional tool stages
python3 recon/recon.py globe.gov --all-tools

# Same, keeping outputs in the private workspace
python3 recon/recon.py globe.gov --all-tools --out ../nasa/recon/output/globe.gov

# Per-subdomain Wayback/CDX harvest (passive archive.org queries only)
python3 recon/wayback_subs.py globe.gov \
  --hosts-file ../nasa/recon/output/globe.gov/subdomains.txt \
  --out ../nasa/recon/output/globe.gov/wayback_subs \
  --delay 1.0 --limit 5000 --resume

# Offline gf filter over cached/archived URLs and endpoints (no network requests)
python3 recon/gf_url_filter.py --domain globe.gov \
  --out ../nasa/recon/output/globe.gov/gf_filter

# Passive only — subdomains + historical URLs, no requests to NASA hosts
python3 recon/recon.py nasa.gov --passive-only --subfinder

# Useful knobs
python3 recon/recon.py globe.gov --all-tools \
  --max-pages 150 --max-depth 2 --max-js 50 \
  --max-hosts 250 --delay 0.35 --timeout 12 \
  --max-wayback 3000 --max-commoncrawl 3000 --certspotter-pages 10
```

### Options

| Flag | Default | Meaning |
|---|---:|---|
| `--passive-only` | off | Only query third-party passive sources; don't touch NASA hosts |
| `--delay` | `0.4` | Global minimum spacing between outbound requests (seconds) |
| `--workers` | `4` | Homepage-probe workers (all requests share the global limiter) |
| `--max-hosts` | `250` | Cap on hosts probed |
| `--max-pages` | `150` | Cap on crawl page fetches |
| `--max-depth` | `2` | Crawl link depth from homepage/sitemap seeds |
| `--max-js` | `40` | Cap on in-scope JS files downloaded and analyzed |
| `--max-wayback` | `3000` | Wayback CDX URL cap |
| `--max-commoncrawl` | `3000` | Common Crawl URL cap |
| `--certspotter-pages` | `10` | Cert Spotter pages (100 certs/page) |
| `--no-wayback` | off | Skip Wayback CDX |
| `--skip-dns` | off | Skip DNS resolution |
| `--all-tools` | off | Enable Subfinder, httpx, nuclei (safe info/tech only), and AuthSlicer stages |
| `--subfinder` | off | Passive subdomain discovery via Subfinder |
| `--httpx` | off | Probe hosts with ProjectDiscovery httpx (reuses global rate limit) |
| `--nuclei` | off | Run ONLY `http/technologies/tech-detect.yaml` (info severity; no fuzz/intrusive/exploit templates) |
| `--authslicer` | off | Run AuthSlicer's 24 spoofed headers against baseline 401/403 hosts via the global limiter |
| `--out` | `output/<domain>` | Output directory |
| `--unsafe-any-domain` | off | Bypass the NASA VDP root allowlist (separate authorization only) |

### Safety rails baked in

- Root allowlist: only `nasa.gov`, `usgeo.gov`, `globe.gov` unless explicitly overridden.
- Every URL/host is re-validated against the root domain before request or crawl.
- Only `GET`; no form submission, no login attempts, no mutation endpoints.
- Skips logout/delete/reset/checkout/cart-like paths and binary/static files for crawling.
- Honours `robots.txt` `Disallow` rules for crawling (homepage and standard files are still read once).
- Global rate limiter; browser-like UA with `NASA-VDP-Recon/1.0` identifier; 1 retry on 502/503/504 only.
- AWS WAF challenges (`x-amzn-waf-action: challenge`) are detected and skipped — not bypassed.
- Bounded body sizes, redirect targets checked for scope, no out-of-scope requests.
- Cookie values and JS secret values are **not** stored; only cookie names/flags and keyword identifiers.
- External tools are optional and opt-in. Subfinder only queries passive sources; httpx is rate-limited; nuclei is restricted to the single info/tech-detect template; AuthSlicer's payload set is integrated into the Python rate limiter (no upstream burst behavior) and only runs where the baseline is already 401/403.
- A changed status after a spoofed header (e.g. 403 → 200) is recorded as a **candidate only**. Validate manually: WAF/custom error pages, redirects, and public pages can produce false positives.

## What it collects

**Passive (third-party sources)**
- HackerTarget host search, Cert Spotter certificate transparency, RapidDNS, urlscan.io search
- Common Crawl index (latest crawl), Wayback CDX (collapsed 200 URLs)
- Root DNS: NS, MX, TXT, A, AAAA, SOA, CAA (via `dig`)

**Active (in-scope, gentle)**
- DNS resolution of discovered hosts
- Homepage probe for every discovered host (HTTPS with HTTP fallback)
- HTML parse: title, meta, links, scripts, inline scripts, resources, iframes, comments, forms + inputs
- `robots.txt`, `sitemap.xml` (bounded recursion), `/.well-known/security.txt`
- Same-scope crawl (round-robin across hosts, depth-limited, robots-aware)
- In-scope JS download + URL/endpoint/param extraction + source-map references + keyword identifiers
- Public Swagger/OpenAPI specs discovered in pages/JS: paths, methods, parameters, summaries
- Fingerprinting: server/powered-by headers, cookies, WordPress/Drupal/Joomla/Liferay, React/Next/Vue/Angular, jQuery/Bootstrap/Moment, Swagger UI, GraphQL, etc.
- Optional external stages: Subfinder hostnames; httpx status/title/tech JSONL; nuclei tech-detect matchers; AuthSlicer header-check candidate status changes.

## Output layout (`output/<domain>/`)

> **Public repo note:** run outputs are intentionally **not** committed here. They can include
> target-specific leads and recon data, so they are stored separately in a private workspace.
> Use `--out /path/outside/this/repo/<domain>` when running the script.

| File | Contents |
|---|---|
| `report.md` | Human-readable summary, live hosts table, leads grouped for manual review |
| `summary.json` | Full structured data: hosts, pages, JS, API docs, params, leads, failures |
| `subdomains.txt` | All unique in-scope subdomains discovered |
| `hosts_live.tsv` | Live hosts with status, title, server, tech, final URL |
| `dead_hosts.txt` | Unresolved/failed hosts and errors |
| `urls.txt` | All captured in-scope URLs (passive + crawl + JS + API specs) |
| `external_urls.txt` | Referenced out-of-scope URLs (for awareness only — do not test) |
| `sitemap_urls.txt` | URLs harvested from robots/sitemaps |
| `endpoints_interesting.txt` | Scored in-scope URLs (API/auth/file/query hints) |
| `api_endpoints.txt` | API-like URLs |
| `api_docs_paths.txt` | Endpoints parsed from public Swagger/OpenAPI specs |
| `auth_endpoints.txt` | Auth-related URLs |
| `parameters.txt` / `parameters.json` | Parameter names, counts, sample URLs |
| `forms.json` | Forms with actions, methods, input names/types |
| `js_files.txt` | In-scope and external JS URLs seen |
| `js_interesting.txt` | JS/inline sources with keyword identifiers (no values) |
| `source_maps.txt` | Referenced source maps |
| `cloud_refs.txt` | Referenced cloud/third-party URLs (do not test out-of-scope) |
| `passive_sources.json` | Per-source host/URL counts and errors |
| `subfinder.txt` | Hostnames discovered by Subfinder (if enabled) |
| `httpx.jsonl` | httpx probe results (if enabled) |
| `nuclei_tech.jsonl` | Nuclei tech-detect matches (if enabled) |
| `authslicer.json` | Full AuthSlicer header-check results per baseline 401/403 target |
| `authslicer_hits.txt` | Candidate status changes only (baseline 401/403 → other status) |
| `raw/hosts/` | Saved homepage HTML per live host |
| `raw/pages/` | Saved crawled HTML pages |
| `raw/js/` | Saved in-scope JS files |
| `raw/docs/` | Saved public Swagger/OpenAPI JSON specs |

## HTTP 401/403 filter via httpx (`httpx_filter_401_403.py`)

Filters a host list down to auth-gated responses using httpx (`-mc 401,403`), with
rate limiting and JSON parsing. This only identifies 401/403 candidates; it does not
attempt auth bypass or run AuthSlicer.

```bash
python3 recon/httpx_filter_401_403.py \
  --hosts-file ../nasa/recon/output/globe.gov/subdomains.txt \
  --out ../nasa/recon/output/globe.gov/httpx_401_403 \
  --rate-limit 2 --threads 1 --timeout 12
```

Outputs: `status_401_hosts.txt`, `status_403_hosts.txt`, `auth_gated_hosts.txt`,
matching URL lists, `auth_gated.tsv`, `httpx_matches.jsonl`, and `summary.json`.

## GF cached-URL filter (`gf_url_filter.py`)

Uses [tomnomnom/gf](https://github.com/tomnomnom/gf) locally to filter archived/cached
URLs and endpoints from Wayback plus normal recon output into lead categories:

| Pattern | What it flags |
|---|---|
| `idor` | object-reference query parameters, numeric/UUID object paths, `file=`/`doc=`/`user=`-style parameters |
| `sensitive-data` | sensitive parameter names, `.env`/`.git`/backup/dump paths, data export formats |
| `tokens` | token/key/session parameters and embedded JWTs in cached URLs |
| `admin-panels` | admin/management paths, debug consoles, Actuator, Swagger UI, API docs, Liferay JSONWS |

```bash
# Auto-select cached/archived URL + endpoint files for a domain
python3 recon/gf_url_filter.py --domain globe.gov \
  --out ../nasa/recon/output/globe.gov/gf_filter

# Or pass specific files
python3 recon/gf_url_filter.py \
  ../nasa/recon/output/globe.gov/wayback_subs/wayback_urls.txt \
  ../nasa/recon/output/globe.gov/wayback_subs/endpoints_interesting.txt \
  --out ../nasa/recon/output/globe.gov/gf_filter

# Single category
python3 recon/gf_url_filter.py --domain nasa.gov --patterns idor
```

- Runs **entirely offline**: it only reads local URL files and invokes local `gf`/`grep`;
  it sends **no network requests** to NASA hosts or archive.org.
- Explicit file arguments are processed as-is; `--domain` alone auto-selects the known
  Wayback and recon URL files for that domain.
- Copies the bundled `gf_patterns/*.json` into `~/.gf` (or `~/.config/gf`, whichever
  gf uses) unless `--no-install-patterns` is passed. `setup_external_tools.sh` installs
  `gf` via Go when Go is available and copies the patterns.
- Scope-checks URLs against the NASA VDP roots (`nasa.gov`, `usgeo.gov`, `globe.gov`)
  before matching; with `--domain`, only that root is kept.
- Outputs: `gf_input_urls.txt`, per-pattern `gf_<pattern>.txt`, `gf_all_matches.txt`,
  `gf_multi_category.txt`, `gf_matches.tsv`, `gf_by_host.tsv`, and `gf_summary.json`.
- Matches are **unvalidated clues only** — an `id`, token, admin path, or archived
  `.env` URL is not a vulnerability. Verify manually and only report reproducible impact.

## Per-subdomain Wayback script (`wayback_subs.py`)

Runs one Wayback CDX query per subdomain (from `subdomains.txt`) to recover URLs that
live crawling and normal content discovery miss: archived endpoints, cached pages,
query-bearing URLs, old parameters, and paths that no longer appear on the site.

```bash
python3 recon/wayback_subs.py globe.gov \
  --hosts-file ../nasa/recon/output/globe.gov/subdomains.txt \
  --out ../nasa/recon/output/globe.gov/wayback_subs
```

- Default engine `cdx` queries the public Wayback CDX API directly and keeps status, MIME type, timestamp, and length metadata. It is polite: sequential by default with a 1s delay, retries with backoff on 429/5xx, and `--resume` reuses saved per-host raw responses.
- `--engine waybackurls` invokes the installed `waybackurls` binary per subdomain if you prefer the tool itself (URLs only, no status metadata).
- It only contacts `web.archive.org`; it sends **no requests to NASA hosts**.
- Outputs: `wayback_urls.txt`, `wayback_urls.tsv`, `cache_urls_200.txt`, `urls_with_params.txt`, `endpoints_interesting.txt`, `parameters.txt`, `hosts_wayback.tsv`, `wayback_summary.json`, and `raw/cdx/`.
- Archived URLs are historical leads only. Some may now be removed, protected, or out of scope; validate manually before reporting.

## Target selection (Dec 2026 baseline)

| Target | Subdomains found | Notes |
|---|---:|---|
| `nasa.gov` | 249 (limited passive run) | Massive, WordPress, heavily hunted; ~19k accepted reports on the program |
| `globe.gov` | 78 | Many `dev`/`staging`/`new` hosts, Liferay portal, Tomcat, Express/Swagger API, Angular app — best ROI |
| `usgeo.gov` | 2 | Tiny static-style site (apex + `www`) |

`globe.gov` was chosen for the full run: highest accessible feature/attack surface per host,
less saturation than `nasa.gov`, and several live non-production-looking environments in scope.

## Program rules to keep in mind

- Verify the live scope on Bugcrowd before every session (`nasa.gov`, `usgeo.gov`, `globe.gov` + subdomains).
- Out of scope by policy: DoS/rate-limit/spam, social engineering, scan-only reports, missing-header/TLS/version-disclosure reports, `/wp-json/wp/v2/users`, `xmlrpc.php`, directory listing, clickjacking without sensitive action, known-vulnerable libraries without a working PoC, verbose errors.
- No compensation; LORs only for validated, accepted, fixed P1–P4 reports.
- Stop immediately if non-public sensitive data appears; report only through Bugcrowd; keep findings confidential per program terms.
- Lead → validated → impact → reproducible PoC → report. Do not submit automated scan output.
