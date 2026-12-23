#!/usr/bin/env python3
"""Recon library: polite HTTP, passive discovery, HTML/JS parsing, fingerprinting.

Built for NASA's Bugcrowd VDP. Passive sources and gentle, GET-only observation.
"""
from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36 NASA-VDP-Recon/1.0 (authorized Bugcrowd VDP research)"
)

# Only NASA VDP roots from the live Bugcrowd scope table. Override with --unsafe-any-domain.
ALLOWED_ROOTS = {"nasa.gov", "usgeo.gov", "globe.gov"}

SKIP_PATH_RE = re.compile(
    r"/(?:logout|log-out|signout|sign-out|logoff|delete|remove|destroy|revoke|"
    r"unsubscribe|reset-password|resetpassword|checkout|cart)(?:[/?#._-]|$)",
    re.I,
)
SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".tif", ".tiff",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".wav", ".avi", ".mov",
    ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".tar", ".rar", ".7z", ".exe", ".msi",
    ".dmg", ".iso", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".csv", ".rtf",
}
HTML_EXT = {".html", ".htm", ".xhtml", ".php", ".asp", ".aspx", ".jsp", ".do", ".action", ""}

ABS_URL_RE = re.compile(r"https?://[^\s\"'<>`)\\]+", re.I)
QUOTED_PATH_RE = re.compile(r"""['"`](/(?!/)[A-Za-z0-9_\-./~%?=&:@+#]{1,300})['"`]""")
PROTO_REL_RE = re.compile(r"""['"`]((?:https?:)?//[^\s"'`<>)\\]+)['"`]""", re.I)
REL_PATH_RE = re.compile(r"""['"`]([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.~%?=&:@+~-]+)+)['"`]""")
REL_CALL_RE = re.compile(r"""(?:fetch|axios(?:\.[a-z]+)?|\.open)\s*\(\s*['"`]([^'"`\s]{1,300})['"`]""", re.I)
MIME_LIKE_RE = re.compile(r"^[a-zA-Z]+/[a-zA-Z0-9.+-]+$")
MIME_PREFIXES = {"text", "application", "image", "font", "audio", "video", "multipart", "message", "model"}

API_PATH_RE = re.compile(
    r"(?:^|/)(?:api|rest|graphql|gql|jsonws|o|search|query|data|export|import|upload|"
    r"files?|download|media|assets|users?|accounts?|profile|admin|login|signin|auth|"
    r"oauth|sso|token|debug|actuator|swagger|openapi|docs|ws|socket|webhook|proxy|"
    r"redirect|callback|invite|register|portal|json|xml|services?)(?:/|$|\?|\.|_)",
    re.I,
)
SENSITIVE_PARAM_RE = re.compile(
    r"^(?:id|uid|user|userid|user_id|account|accountid|file|filename|path|url|uri|"
    r"next|redirect|redirect_uri|return|returnurl|callback|token|key|apikey|api_key|"
    r"secret|debug|admin|role|email|query|q|search|page|sort|filter|template|view|"
    r"lang|locale|format|download|export|proxy|host|domain|site|dest|target|src)$",
    re.I,
)


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


class RateLimiter:
    """Global minimum spacing between outbound requests (serialized starts)."""

    def __init__(self, interval: float):
        self.interval = max(0.0, float(interval))
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if self.interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            if now < self._next:
                time.sleep(self._next - now)
            self._next = time.monotonic() + self.interval


_tls = threading.local()


def get_session() -> requests.Session:
    s = getattr(_tls, "session", None)
    if s is None:
        s = requests.Session()
        s.headers.update({
            "User-Agent": UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
            "Accept-Language": "en-US,en;q=0.9",
        })
        retry = Retry(
            total=1, connect=1, read=1, backoff_factor=0.5,
            status_forcelist=[502, 503, 504], allowed_methods=frozenset(["GET"]),
            raise_on_status=False, respect_retry_after_header=False,
        )
        adapter = HTTPAdapter(max_retries=retry, pool_connections=8, pool_maxsize=8)
        s.mount("https://", adapter)
        s.mount("http://", adapter)
        _tls.session = s
    return s


def fetch(url, limiter, timeout=12, max_bytes=2_000_000, allow_redirects=True, headers=None):
    """GET a URL politely. Returns a plain dict; never raises for network errors."""
    sess = get_session()
    limiter.wait()
    started = time.monotonic()
    try:
        r = sess.get(url, timeout=timeout, allow_redirects=allow_redirects, stream=True, headers=headers or {})
    except requests.RequestException as e:
        return {"ok": False, "url": url, "error": f"{type(e).__name__}: {str(e)[:200]}"}

    content = bytearray()
    truncated = False
    try:
        for chunk in r.iter_content(65536):
            if not chunk:
                continue
            content.extend(chunk)
            if len(content) >= max_bytes:
                truncated = True
                del content[max_bytes:]
                break
    except Exception as e:
        err = f"{type(e).__name__}: {str(e)[:200]}"
        try:
            r.close()
        except Exception:
            pass
        return {"ok": False, "url": url, "error": err, "status": r.status_code}

    hdrs = {}
    try:
        for k, v in r.headers.items():
            lk = k.lower()
            if lk == "set-cookie":
                continue
            hdrs[lk] = str(v)[:600]
    except Exception:
        pass

    cookies = []
    try:
        for sc in r.raw.headers.getlist("Set-Cookie"):
            parts = [p.strip() for p in sc.split(";") if p.strip()]
            if not parts:
                continue
            name = parts[0].split("=", 1)[0]
            attrs = {}
            for p in parts[1:]:
                if "=" in p:
                    k, v = p.split("=", 1)
                    attrs[k.strip().lower()] = v.strip()
                else:
                    attrs[p.strip().lower()] = True
            cookies.append({
                "name": name,
                "secure": bool(attrs.get("secure")),
                "httponly": bool(attrs.get("httponly")),
                "samesite": attrs.get("samesite"),
                "path": attrs.get("path"),
                "domain": attrs.get("domain"),
            })
    except Exception:
        pass

    try:
        history = [
            {"url": h.url, "status": h.status_code, "location": h.headers.get("Location")}
            for h in r.history
        ]
    except Exception:
        history = []
    final_url, status = r.url, r.status_code
    try:
        r.close()
    except Exception:
        pass
    return {
        "ok": True, "url": url, "final_url": final_url, "status": status,
        "headers": hdrs, "content": bytes(content), "truncated": truncated,
        "cookies": cookies, "history": history,
        "elapsed": round(time.monotonic() - started, 2),
    }


def text_of(content: bytes, headers=None, max_chars=None) -> str:
    enc = None
    if headers:
        m = re.search(r"charset=([\w-]+)", headers.get("content-type", ""), re.I)
        if m:
            enc = m.group(1)
    try:
        t = content.decode(enc or "utf-8", errors="replace")
    except LookupError:
        t = content.decode("utf-8", errors="replace")
    return t[:max_chars] if max_chars else t


def waf_challenge(fr) -> str | None:
    if not fr or not fr.get("ok"):
        return None
    h = fr.get("headers") or {}
    if h.get("x-amzn-waf-action", "").lower() == "challenge":
        return "aws_waf_challenge"
    if "awsWafCookie" in text_of(fr.get("content", b"")[:4096]):
        return "aws_waf_challenge"
    if fr.get("status") == 202 and b"awswaf" in fr.get("content", b"")[:8192].lower():
        return "aws_waf_challenge"
    return None


# --------------------------------------------------------------------------- scope/url helpers

def in_scope_host(host: str, root: str) -> bool:
    host = (host or "").lower().rstrip(".")
    return host == root or host.endswith("." + root)


def url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def normalize_subdomain(raw: str, root: str) -> str | None:
    s = (raw or "").strip().lower()
    if not s or "*" in s:
        return None
    if s.startswith(("http://", "https://")):
        s = url_host(s)
    s = s.split("/")[0].split(":")[0].strip(".")
    if not s or s.startswith(".") or not re.fullmatch(r"[a-z0-9.-]+", s):
        return None
    if not in_scope_host(s, root):
        return None
    return s


def normalize_url(url: str, base: str | None = None) -> str | None:
    raw = (url or "").strip()
    if not raw:
        return None
    low = raw.lower()
    if low.startswith(("javascript:", "mailto:", "tel:", "data:", "blob:", "#")):
        return None
    try:
        if base:
            raw = urljoin(base, raw)
        elif raw.startswith("//"):
            raw = "https:" + raw
        p = urlsplit(raw)
        if p.scheme not in ("http", "https"):
            return None
        host = (p.hostname or "").lower().rstrip(".")
        if not host or not re.fullmatch(r"[a-z0-9.-]+", host):
            return None
        port = p.port
    except ValueError:
        return None
    netloc = host
    if port and not ((p.scheme == "http" and port == 80) or (p.scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    path = p.path or "/"
    return urlunsplit((p.scheme, netloc, path, p.query, ""))


def url_path(url: str) -> str:
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return "/"


def url_ext(url: str) -> str:
    p = url_path(url).lower()
    base = p.rsplit("/", 1)[-1]
    if "." not in base:
        return ""
    return "." + base.rsplit(".", 1)[-1]


def should_skip_url(url: str) -> bool:
    p = url_path(url)
    if SKIP_PATH_RE.search(p):
        return True
    if url_ext(url) in SKIP_EXT:
        return True
    return False


# --------------------------------------------------------------------------- HTML parsing

class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = set()
        self.scripts = set()
        self.inline_scripts = []
        self.forms = []
        self.meta = {}
        self.resources = set()
        self.iframes = set()
        self.comments = []
        self.title_parts = []
        self.base_href = None
        self._in_title = False
        self._in_script = False
        self._script_buf = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        tag = tag.lower()
        if tag == "a" and a.get("href"):
            self.links.add(a["href"])
        elif tag == "link" and a.get("href"):
            self.resources.add(a["href"])
            if a.get("rel", "").lower() not in ("stylesheet", "preload", "modulepreload", "manifest", "icon", "shortcut icon", "apple-touch-icon"):
                self.links.add(a["href"])
        elif tag == "script":
            if a.get("src"):
                self.scripts.add(a["src"])
            else:
                self._in_script = True
                self._script_buf = []
        elif tag in ("img", "iframe", "embed", "source", "video", "audio", "track"):
            for k in ("src", "data-src", "poster"):
                if a.get(k):
                    (self.iframes if tag == "iframe" else self.resources).add(a[k])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
        elif tag in ("input", "select", "textarea", "button"):
            if self._form is not None:
                self._form["inputs"].append({"tag": tag, "name": a.get("name", ""), "type": a.get("type", tag), "id": a.get("id", "")})
        elif tag == "meta":
            key = a.get("name") or a.get("property") or a.get("http-equiv") or ""
            if key:
                self.meta[key.lower()] = a.get("content", "")[:300]
        elif tag == "title":
            self._in_title = True
        elif tag == "base" and a.get("href"):
            self.base_href = a["href"]
        for k, v in a.items():
            if k.startswith("data-") and v and any(t in k for t in ("url", "api", "endpoint", "src", "href", "path")):
                self.links.add(v)
        if tag == "input" or tag == "form":
            for k in ("action", "formaction"):
                if a.get(k):
                    self.links.add(a[k])

    def handle_data(self, data):
        if self._in_title:
            self.title_parts.append(data)
        if self._in_script:
            self._script_buf.append(data)

    def handle_comment(self, data):
        if len(self.comments) < 50 and data.strip():
            self.comments.append(data.strip()[:500])

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
        elif tag == "script" and self._in_script:
            self._in_script = False
            self.inline_scripts.append("".join(self._script_buf))
            self._script_buf = []
        elif tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def result(self):
        return {
            "title": re.sub(r"\s+", " ", "".join(self.title_parts)).strip()[:200],
            "links": sorted(self.links),
            "scripts": sorted(self.scripts),
            "inline_scripts": self.inline_scripts,
            "forms": self.forms,
            "meta": self.meta,
            "resources": sorted(self.resources),
            "iframes": sorted(self.iframes),
            "comments": self.comments,
            "base_href": self.base_href,
        }


def parse_html(html_text: str) -> dict:
    p = PageParser()
    try:
        p.feed(html_text or "")
        p.close()
    except Exception:
        pass
    return p.result()


# --------------------------------------------------------------------------- JS / text extraction

def extract_refs(text: str):
    """Return (absolute_or_protorel_urls, quoted_paths, sourcemaps, keyword_hits)."""
    text = text or ""
    urls = set()
    paths = set()
    maps = set()
    for m in ABS_URL_RE.finditer(text):
        urls.add(m.group(0).rstrip(".,;"))
    for m in QUOTED_PATH_RE.finditer(text):
        p = m.group(1).rstrip(".,;")
        if p and p != "/":
            paths.add(p)
    for m in PROTO_REL_RE.finditer(text):
        u = m.group(1)
        if u.startswith("//"):
            u = "https:" + u
        urls.add(u)
    for m in REL_PATH_RE.finditer(text):
        p = m.group(1).rstrip(".,;")
        if not p or p.startswith(("http:", "https:", "//")):
            continue
        if MIME_LIKE_RE.match(p) and p.split("/", 1)[0].lower() in MIME_PREFIXES:
            continue
        if not any(ch in p for ch in ("/", "?", ".", "-")):
            continue
        paths.add(p)
    for m in REL_CALL_RE.finditer(text):
        p = m.group(1).strip().rstrip(".,;")
        if p and not p.startswith(("/", "http:", "https:", "//", "#")):
            paths.add(p)
    for m in re.finditer(r"sourceMappingURL=([^\s'\"*]+)", text, re.I):
        maps.add(m.group(1).rstrip(";,)"))
    kw = set()
    for m in re.finditer(
        r"\b(api[_-]?key|apikey|client[_-]?id|client[_-]?secret|secret|token|password|"
        r"authorization|bearer|tenant|graphql|websocket|wss?|developer[_-]?key|"
        r"access[_-]?key|private[_-]?key|secret[_-]?key|globe[a-z]*key)\b", text, re.I
    ):
        kw.add(m.group(1).lower())
    return urls, paths, maps, kw


def parse_robots(text: str):
    sitemaps, disallow = [], []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "sitemap" and v:
            sitemaps.append(v)
        elif k == "disallow" and v:
            disallow.append(v)
    return {"sitemaps": sitemaps, "disallow": disallow}


LOC_RE = re.compile(r"<loc>\s*(.*?)\s*</loc>", re.I | re.S)


def parse_sitemap(xml_text: str):
    return [re.sub(r"\s+", "", m.group(1)) for m in LOC_RE.finditer(xml_text or "")]


def robots_allows(path: str, disallow: list[str]) -> bool:
    if not disallow:
        return True
    for rule in disallow:
        if rule == "/":
            return False
        if rule and path.startswith(rule):
            return False
    return True


# --------------------------------------------------------------------------- fingerprinting

def fingerprint(headers: dict, text: str, cookies: list[dict], scripts: set[str] | list[str]) -> list[str]:
    tech = set()
    h = {k.lower(): v for k, v in (headers or {}).items()}
    srv = h.get("server", "").lower()
    xp = h.get("x-powered-by", "").lower()
    via = h.get("via", "").lower()
    gen = h.get("x-generator", "").lower()
    if "awselb" in srv or "awsalb" in srv:
        tech.add("AWS ALB/ELB")
    if "cloudflare" in srv or "cf-ray" in h:
        tech.add("Cloudflare")
    if "cloudfront" in via or "cloudfront" in h.get("x-cache", "").lower():
        tech.add("Amazon CloudFront")
    if "tomcat" in srv:
        tech.add("Apache Tomcat")
    if "nginx" in srv:
        tech.add("nginx")
    if "apache" in srv and "tomcat" not in srv:
        tech.add("Apache httpd")
    if "express" in xp:
        tech.add("Express")
    if "php" in xp:
        tech.add("PHP")
    if "asp.net" in xp or "x-aspnet-version" in h or "x-aspnetmvc-version" in h:
        tech.add("ASP.NET")
    if "passenger" in xp:
        tech.add("Phusion Passenger")
    if "microsoft-iis" in srv or "iis" in srv:
        tech.add("Microsoft IIS")
    if "openresty" in srv:
        tech.add("OpenResty")
    if "gunicorn" in srv:
        tech.add("Gunicorn")
    if "drupal" in gen or "x-drupal-cache" in h or "x-drupal-dynamic-cache" in h:
        tech.add("Drupal")
    if "wordpress" in gen:
        tech.add("WordPress")
    if "joomla" in gen:
        tech.add("Joomla")
    cookie_names = " ".join(c.get("name", "") for c in (cookies or [])).lower()
    if "jsessionid" in cookie_names:
        tech.add("Java servlet (JSESSIONID)")
    if "phpsessid" in cookie_names:
        tech.add("PHP session")
    if "asp.net_sessionid" in cookie_names:
        tech.add("ASP.NET session")

    low = (text or "").lower()
    patterns = [
        ("WordPress", r"wp-content|wp-includes|wp-json|/wp-admin"),
        ("Drupal", r"drupal|sites/default/files|/sites/default/|drupalsettings"),
        ("Joomla", r"joomla|/media/jui/|/components/com_"),
        ("Liferay", r"p_p_id=|liferay|com_liferay|/o/[a-z0-9_-]+-theme|aui\.base\.js|liferay-theme"),
        ("jQuery", r"jquery(?:[-.][\d.]+)?(?:\.min)?\.js"),
        ("Bootstrap", r"bootstrap(?:\.bundle)?(?:[-.][\d.]+)?(?:\.min)?\.(?:js|css)"),
        ("Moment.js", r"moment(?:[-.][\d.]+)?(?:\.min)?\.js"),
        ("React", r"data-reactroot|__react|react(?:-dom)?(?:\.production)?(?:\.min)?\.js"),
        ("Next.js", r"__next_data__|/_next/"),
        ("Vue.js", r"data-v-[0-9a-f]{6,}|__nuxt__|vue(?:\.runtime)?(?:\.global)?(?:\.prod)?\.js"),
        ("Angular", r"ng-version=|ng-app=|angular(?:\.min)?\.js"),
        ("Swagger UI", r"swagger-ui|swagger-ui-bundle|swagger-ui-standalone|swagger-resources"),
        ("GraphQL", r"/graphql\b|graphql\.js|apollo-client|urql"),
        ("Google Analytics/GTM", r"googletagmanager\.com|gtag\(|google-analytics\.com|ga\("),
        ("Font Awesome", r"font-awesome|fontawesome"),
        ("Webpack", r"webpackjsonp|__webpack_require__|webpackchunk"),
        ("Source map referenced", r"sourcemappingurl="),
    ]
    for name, pat in patterns:
        if re.search(pat, low):
            tech.add(name)
    for lib, pat in [
        ("jQuery", r"jquery[-.]([\d]+\.[\d]+\.[\d]+)"),
        ("Bootstrap", r"bootstrap[-.]([\d]+\.[\d]+\.[\d]+)"),
        ("Moment.js", r"moment[-.]([\d]+\.[\d]+\.[\d]+)"),
    ]:
        m = re.search(pat, low)
        if m:
            tech.add(f"{lib} {m.group(1)}")
    return sorted(tech)


# --------------------------------------------------------------------------- passive sources

def _api_get(url, limiter, timeout, max_bytes=10_000_000, timeout_override=None):
    return fetch(url, limiter, timeout=timeout_override or timeout, max_bytes=max_bytes)


def src_hackertarget(root, args, limiter):
    fr = _api_get(f"https://api.hackertarget.com/hostsearch/?q={root}", limiter, args.timeout, 2_000_000)
    if not fr.get("ok"):
        return {"hosts": set(), "error": fr.get("error")}
    if fr["status"] != 200:
        return {"hosts": set(), "error": f"HTTP {fr['status']}"}
    txt = text_of(fr["content"]).strip()
    if not txt or txt.lower().startswith(("error", "api count exceeded")):
        return {"hosts": set(), "error": txt[:160] or "empty"}
    hosts = set()
    for line in txt.splitlines():
        if "," in line:
            h = normalize_subdomain(line.split(",", 1)[0], root)
            if h:
                hosts.add(h)
    return {"hosts": hosts, "error": None}


def src_certspotter(root, args, limiter):
    names, pages, certs = set(), 0, 0
    params = urlencode({"domain": root, "include_subdomains": "true", "expand": "dns_names"})
    url = f"https://api.certspotter.com/v1/issuances?{params}"
    err = None
    while url and pages < args.certspotter_pages:
        fr = _api_get(url, limiter, args.timeout, 5_000_000)
        if not fr.get("ok"):
            err = fr.get("error")
            break
        if fr["status"] == 429:
            err = "HTTP 429 rate limited"
            break
        if fr["status"] != 200:
            err = (
                f"HTTP {fr['status']}: {text_of(fr['content'])[:120].strip()}"
                if pages == 0 else
                f"pagination stopped after {pages} page(s): HTTP {fr['status']}"
            )
            break
        try:
            j = json.loads(fr["content"])
        except Exception as e:
            err = f"JSON error: {e}"
            break
        certs += len(j)
        for entry in j:
            for n in entry.get("dns_names", []):
                h = normalize_subdomain(n, root)
                if h:
                    names.add(h)
        link = fr["headers"].get("link", "")
        m = re.search(r'<([^>]+)>;\s*rel="next"', link)
        url = m.group(1) if (m and 'results="false"' not in link) else None
        pages += 1
    return {"hosts": names, "pages": pages, "certs": certs, "error": err}


def src_rapiddns(root, args, limiter):
    fr = _api_get(f"https://rapiddns.io/subdomain/{root}?full=1", limiter, args.timeout, 5_000_000)
    if not fr.get("ok"):
        return {"hosts": set(), "error": fr.get("error")}
    if fr["status"] != 200:
        return {"hosts": set(), "error": f"HTTP {fr['status']}"}
    html = text_of(fr["content"])
    pat = re.compile(r"<td>\s*([A-Za-z0-9_.-]+\." + re.escape(root) + r")\s*</td>", re.I)
    hosts = {h for m in pat.finditer(html) if (h := normalize_subdomain(m.group(1), root))}
    return {"hosts": hosts, "error": None}


def src_urlscan(root, args, limiter):
    hosts, urls = set(), set()
    q = urlencode({"q": f"domain:{root}", "size": "100"})
    fr = _api_get(f"https://urlscan.io/api/v1/search/?{q}", limiter, args.timeout, 3_000_000)
    if not fr.get("ok"):
        return {"hosts": hosts, "urls": urls, "error": fr.get("error")}
    if fr["status"] != 200:
        return {"hosts": hosts, "urls": urls, "error": f"HTTP {fr['status']}"}
    try:
        j = json.loads(fr["content"])
    except Exception as e:
        return {"hosts": hosts, "urls": urls, "error": f"JSON error: {e}"}
    for item in j.get("results", []):
        page = item.get("page") or {}
        for cand in (page.get("domain"), url_host(page.get("url", ""))):
            h = normalize_subdomain(cand or "", root)
            if h:
                hosts.add(h)
        for cand in (page.get("url"), (item.get("task") or {}).get("url")):
            n = normalize_url(cand or "")
            if n and in_scope_host(url_host(n), root):
                urls.add(n)
    return {"hosts": hosts, "urls": urls, "total": j.get("total"), "error": None}


def src_commoncrawl(root, args, limiter):
    urls, hosts = set(), set()
    err = None
    try:
        fr = _api_get("https://index.commoncrawl.org/collinfo.json", limiter, args.timeout, 5_000_000)
        if not fr.get("ok") or fr["status"] != 200:
            return {"hosts": hosts, "urls": urls, "error": f"collinfo failed: {fr.get('error') or fr.get('status')}"}
        index = json.loads(fr["content"])[0]["cdx-api"]
        params = urlencode({
            "url": f"*.{root}", "output": "json", "limit": str(args.max_commoncrawl),
            "filter": "status:200", "collapse": "urlkey",
        })
        fr = _api_get(f"{index}?{params}", limiter, args.timeout, 25_000_000, timeout_override=max(args.timeout, 60))
        if not fr.get("ok"):
            return {"hosts": hosts, "urls": urls, "error": fr.get("error")}
        if fr["status"] != 200:
            return {"hosts": hosts, "urls": urls, "error": f"HTTP {fr['status']}: {text_of(fr['content'])[:120]}"}
        for line in text_of(fr["content"]).splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if "error" in rec:
                err = str(rec["error"])[:160]
                break
            n = normalize_url(rec.get("url", ""))
            if n and in_scope_host(url_host(n), root):
                urls.add(n)
                hosts.add(url_host(n))
        return {"hosts": hosts, "urls": urls, "index": index, "error": err}
    except Exception as e:
        return {"hosts": hosts, "urls": urls, "error": f"{type(e).__name__}: {e}"}


def src_wayback(root, args, limiter):
    urls, hosts = set(), set()
    params = urlencode({
        "url": root, "matchType": "domain", "output": "json",
        "fl": "original,timestamp,statuscode,mimetype",
        "filter": "statuscode:200", "collapse": "urlkey", "limit": str(args.max_wayback),
    })
    fr = _api_get(f"https://web.archive.org/cdx/search/cdx?{params}", limiter, args.timeout, 25_000_000, timeout_override=max(args.timeout, 60))
    if not fr.get("ok"):
        return {"hosts": hosts, "urls": urls, "error": fr.get("error")}
    if fr["status"] != 200:
        return {"hosts": hosts, "urls": urls, "error": f"HTTP {fr['status']}: {text_of(fr['content'])[:120]}"}
    txt = text_of(fr["content"]).strip()
    if not txt.startswith("["):
        return {"hosts": hosts, "urls": urls, "error": txt[:120]}
    try:
        rows = json.loads(txt)
    except Exception as e:
        return {"hosts": hosts, "urls": urls, "error": f"JSON error: {e}"}
    for row in rows[1:]:
        if not row:
            continue
        n = normalize_url(row[0])
        if n and in_scope_host(url_host(n), root):
            urls.add(n)
            hosts.add(url_host(n))
    return {"hosts": hosts, "urls": urls, "error": None}


def root_dns(root):
    if not shutil.which("dig"):
        return {"error": "dig not installed"}
    out = {}
    for rrtype in ("NS", "MX", "TXT", "A", "AAAA", "SOA", "CAA"):
        try:
            cp = subprocess.run(["dig", "+short", rrtype, root], capture_output=True, text=True, timeout=8)
            vals = [l.strip() for l in cp.stdout.splitlines() if l.strip()]
            if vals:
                out[rrtype] = vals[:20]
        except Exception:
            pass
    return out


def resolve_hosts(hosts, timeout=40):
    def one(h):
        try:
            infos = socket.getaddrinfo(h, None)
            return h, sorted({i[4][0] for i in infos})
        except Exception:
            return h, []

    res = {}
    ex = ThreadPoolExecutor(max_workers=16)
    try:
        futs = {ex.submit(one, h): h for h in hosts}
        done, pending = wait(futs, timeout=timeout)
        for f in done:
            try:
                h, ips = f.result()
                res[h] = ips
            except Exception:
                pass
        for f in pending:
            f.cancel()
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
    return res


def passive_discovery(root, args, limiter):
    """Run all passive sources, never raising. Returns hosts/urls/source metadata."""
    result = {
        "hosts": {root, "www." + root},
        "urls": set(),
        "external_urls": set(),
        "sources": {},
        "dns": root_dns(root),
    }
    sources = [
        ("hackertarget", lambda: src_hackertarget(root, args, limiter)),
        ("certspotter", lambda: src_certspotter(root, args, limiter)),
        ("rapiddns", lambda: src_rapiddns(root, args, limiter)),
        ("urlscan", lambda: src_urlscan(root, args, limiter)),
        ("commoncrawl", lambda: src_commoncrawl(root, args, limiter)),
    ]
    if not args.no_wayback:
        sources.append(("wayback", lambda: src_wayback(root, args, limiter)))
    for name, fn in sources:
        log(f"passive: {name} ...")
        try:
            r = fn()
        except Exception as e:
            r = {"hosts": set(), "urls": set(), "error": f"{type(e).__name__}: {e}"}
        hosts = r.get("hosts") or set()
        urls = r.get("urls") or set()
        result["hosts"] |= hosts
        result["urls"] |= urls
        meta = {k: v for k, v in r.items() if k not in ("hosts", "urls")}
        meta["hosts_found"] = len(hosts)
        meta["urls_found"] = len(urls)
        result["sources"][name] = meta
        log(f"  {name}: {len(hosts)} hosts, {len(urls)} urls" + (f" (error: {meta.get('error')})" if meta.get("error") else ""))

    # Hosts referenced by collected URLs.
    for u in list(result["urls"]):
        h = url_host(u)
        if h and in_scope_host(h, root):
            result["hosts"].add(h)
    # Sanity: only in-scope valid hosts / URLs.
    result["hosts"] = {h for h in result["hosts"] if normalize_subdomain(h, root)}
    result["urls"] = {u for u in result["urls"] if in_scope_host(url_host(u), root)}
    return result
