#!/usr/bin/env python3
"""Broken Link Hijacking Scanner.

Crawl a web application you are authorised to test and report:

* dangling / non-resolving domains   -> broken link hijacking & subdomain takeover candidates
* broken links (404, 410, 403) and connection / TLS errors
* mixed content and external http:// links that lack HSTS
* fuzzable internal URLs (query parameters)
* internal JavaScript files, scanned for hard-coded secrets

Pure standard library, Python 3.8+. Produces an HTML report, a JSON report and
one text file per finding category.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import html
import json
import os
import re
import socket
import ssl
import sys
import threading
import urllib.error
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, quote, urldefrag, urljoin, urlsplit, urlunsplit

__version__ = "2.0.0"

DEFAULT_UA = (
    "Mozilla/5.0 (compatible; BLH-Scanner/%s; "
    "+https://github.com/void010/broken-link-hijacking-scanner)" % __version__
)
MAX_BODY = 2 * 1024 * 1024  # never read more than 2 MiB per response
SCRIPT_DIR = Path(__file__).resolve().parent

# tag -> [(attribute, kind)]
LINK_ATTRS = {
    "a": [("href", "link")],
    "area": [("href", "link")],
    "form": [("action", "form")],
    "link": [("href", "resource")],
    "script": [("src", "script")],
    "img": [("src", "resource")],
    "iframe": [("src", "resource")],
    "frame": [("src", "resource")],
    "source": [("src", "resource")],
    "video": [("src", "resource")],
    "audio": [("src", "resource")],
    "embed": [("src", "resource")],
    "object": [("data", "resource")],
}
SKIP_LINK_RELS = {"dns-prefetch", "preconnect", "prefetch", "preload"}
NON_PAGE_EXTENSIONS = {
    ".pdf", ".zip", ".gz", ".tar", ".rar", ".7z", ".exe", ".dmg", ".iso",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp",
    ".mp3", ".mp4", ".avi", ".mov", ".woff", ".woff2", ".ttf", ".eot",
    ".css", ".js", ".json", ".xml", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
}

# category -> (severity, title, description)
CATEGORIES: "OrderedDict[str, Tuple[str, str, str]]" = OrderedDict([
    ("dns_failure", ("High", "Domains that do not resolve",
                     "Links to hostnames with no DNS record. If the domain is unregistered or a "
                     "dangling subdomain it can be claimed by an attacker (broken link hijacking / "
                     "subdomain takeover). Verify manually before reporting.")),
    ("js_secret", ("High", "Potential secrets in internal JavaScript",
                   "Pattern matches for keys, tokens or credentials inside first-party JS files "
                   "(values are redacted).")),
    ("connection_error", ("Medium", "Connection errors - manual check needed",
                          "Host resolves but the connection was refused, reset or timed out.")),
    ("mixed_content", ("Medium", "Mixed content",
                       "http:// scripts, images, frames or stylesheets loaded by an https:// page.")),
    ("broken_404", ("Low", "Broken links - 404 Not Found", "Links that return 404.")),
    ("broken_410", ("Low", "Broken links - 410 Gone", "Links that return 410.")),
    ("tls_error", ("Low", "TLS / certificate errors",
                   "Links whose TLS handshake or certificate validation failed.")),
    ("insecure_external_link", ("Low", "External http:// links without HSTS",
                                "Outbound plain-HTTP links whose final response does not send "
                                "Strict-Transport-Security.")),
    ("forbidden_403", ("Info", "Forbidden links - 403",
                       "Links returning 403 (may simply be bot protection).")),
    ("fuzzable_url", ("Info", "Fuzzable internal URLs",
                      "First-party URLs with query parameters, grouped by endpoint and parameter names.")),
    ("js_file", ("Info", "Internal JavaScript files", "First-party JS files discovered while crawling.")),
])

SECRET_PATTERNS = OrderedDict([
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("Hard-coded credential assignment", re.compile(
        r"""(?i)\b(?:api[_-]?key|secret|passwd|password|access[_-]?token|auth[_-]?token)\b["']?\s*[:=]\s*["'][^"'\s]{12,}["']""")),
])


# --------------------------------------------------------------------------- helpers
class Colors:
    enabled = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    if enabled and os.name == "nt":
        os.system("")  # enable ANSI escape handling on Windows 10+

    @classmethod
    def wrap(cls, code: str, text: str) -> str:
        return "\033[%sm%s\033[0m" % (code, text) if cls.enabled else text

    green = classmethod(lambda cls, t: cls.wrap("0;32", t))
    red = classmethod(lambda cls, t: cls.wrap("0;31", t))
    yellow = classmethod(lambda cls, t: cls.wrap("1;33", t))


def clean_domain(value: str) -> str:
    value = value.strip().lower()
    for prefix in ("*.", "www."):
        if value.startswith(prefix):
            value = value[len(prefix):]
    return value.rstrip(".")


def read_list(path: Optional[Path]) -> List[str]:
    """Read a text file, ignoring blank lines and #-comments."""
    if not path or not Path(path).is_file():
        return []
    lines = []
    for raw in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        raw = raw.split("#", 1)[0].strip()
        if raw:
            lines.append(raw)
    return lines


def host_matches(host: Optional[str], domains: Iterable[str]) -> bool:
    """True if host equals one of the domains or is a subdomain of it."""
    if not host:
        return False
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


def normalize_url(url: str) -> Optional[str]:
    """Strip fragments/userinfo, lower-case scheme+host, drop default ports, percent-encode."""
    url, _ = urldefrag(url.strip())
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = parts.hostname
    if scheme not in ("http", "https") or not host:
        return None
    host = host.lower()
    netloc = "[%s]" % host if ":" in host else host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc += ":%d" % port
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=~-._")
    query = quote(parts.query, safe="=&%+:/?@!$'()*,;~-._")
    return urlunsplit((scheme, netloc, path, query, ""))


def normalize_target(value: str) -> str:
    value = value.strip()
    if "://" not in value:
        value = "https://" + value
    norm = normalize_url(value)
    if not norm:
        raise ValueError("invalid target URL: %r" % value)
    return norm


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.base: Optional[str] = None
        self.links: List[Tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        attr = {k: (v or "") for k, v in attrs}
        if tag == "base" and attr.get("href") and self.base is None:
            self.base = attr["href"]
            return
        if tag == "link" and SKIP_LINK_RELS & set(attr.get("rel", "").lower().split()):
            return
        for name, kind in LINK_ATTRS.get(tag, ()):
            if attr.get(name, "").strip():
                self.links.append((attr[name].strip(), kind))


def extract_links(body: str, page_url: str) -> List[Tuple[str, str]]:
    """Return [(normalized absolute URL, kind)] for every http(s) reference in an HTML document."""
    parser = _LinkParser()
    try:
        parser.feed(body)
        parser.close()
    except Exception:  # malformed HTML must never abort a scan
        pass
    base = page_url
    if parser.base:
        try:
            base = urljoin(page_url, parser.base)
        except ValueError:
            pass
    found = []
    for raw, kind in parser.links:
        try:
            absolute = urljoin(base, raw)
        except ValueError:
            continue
        norm = normalize_url(absolute)
        if norm:
            found.append((norm, kind))
    return found


def redact(secret: str) -> str:
    return secret[:4] + "..." + secret[-2:] if len(secret) > 10 else "***"


def find_secrets(text: str) -> List[Tuple[str, str]]:
    hits = []
    for label, pattern in SECRET_PATTERNS.items():
        for m in pattern.finditer(text):
            hits.append((label, redact(m.group(0))))
    return list(OrderedDict.fromkeys(hits))


# --------------------------------------------------------------------------- HTTP layer
@dataclass
class Response:
    url: str
    status: int = 0
    headers: Optional[object] = None
    body: bytes = b""
    error_kind: str = ""  # "", dns, tls, timeout, connection, other
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error_kind and 0 < self.status < 400

    def header(self, name: str) -> str:
        return (self.headers.get(name) or "") if self.headers is not None else ""


def classify_error(exc: BaseException) -> Tuple[str, str]:
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(reason, socket.gaierror):
        return "dns", str(reason)
    if isinstance(reason, (ssl.SSLError, ssl.CertificateError)):
        return "tls", str(reason)
    if isinstance(reason, (socket.timeout, TimeoutError)):
        return "timeout", "request timed out"
    if isinstance(reason, ConnectionError):
        return "connection", str(reason)
    return "other", "%s: %s" % (type(reason).__name__, reason)


def http_request(url: str, method: str, timeout: float, ua: str, max_body: int = 0,
                 context: Optional[ssl.SSLContext] = None) -> Response:
    req = urllib.request.Request(url, method=method, headers={
        "User-Agent": ua,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
            body = resp.read(max_body) if max_body else b""
            return Response(url=resp.geturl(), status=resp.status, headers=resp.headers, body=body)
    except urllib.error.HTTPError as exc:
        try:
            return Response(url=exc.url or url, status=exc.code, headers=exc.headers)
        finally:
            exc.close()
    except Exception as exc:  # noqa: BLE001 - every failure mode becomes a classified Response
        kind, msg = classify_error(exc)
        return Response(url=url, error_kind=kind, error=msg)


def dns_lookup(host: str, cache: Dict[str, str]) -> str:
    """Return '' if host resolves, otherwise an error string. Temporary failures resolve to ''."""
    if host in cache:
        return cache[host]
    try:
        socket.getaddrinfo(host, None)
        result = ""
    except socket.gaierror as exc:
        eai_again = getattr(socket, "EAI_AGAIN", None)
        result = "" if (eai_again is not None and exc.errno == eai_again) else str(exc)
    except UnicodeError as exc:
        result = "invalid hostname: %s" % exc
    cache[host] = result
    return result


# --------------------------------------------------------------------------- scanner
@dataclass
class Link:
    parent: str
    kinds: Set[str] = field(default_factory=set)


@dataclass
class ScanResult:
    target: str
    start_url: str
    started: str
    finished: str
    pages_crawled: int
    links_found: int
    findings: Dict[str, List[dict]]

    def counts(self) -> Dict[str, int]:
        return {cat: len(items) for cat, items in self.findings.items()}


class Scanner:
    def __init__(self, target: str, depth: int = 2, threads: int = 20, timeout: float = 15.0,
                 max_pages: int = 500, user_agent: str = DEFAULT_UA,
                 trusted: Iterable[str] = (), in_scope: Iterable[str] = (),
                 js_secrets: bool = True, verify_tls: bool = True, quiet: bool = False) -> None:
        self.target = target
        self.depth = depth
        self.threads = threads
        self.timeout = timeout
        self.max_pages = max_pages
        self.ua = user_agent
        self.trusted = {clean_domain(d) for d in trusted if d.strip()}
        self.in_scope_extra = {clean_domain(d) for d in in_scope if d.strip()}
        self.js_secrets = js_secrets
        self.quiet = quiet
        self.ctx = ssl.create_default_context()
        if not verify_tls:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self._log_lock = threading.Lock()
        self._dns_cache: Dict[str, str] = {}
        self.start_url = ""
        self.internal_domains: Set[str] = set()
        self.links: Dict[str, Link] = {}
        self.pages: Dict[str, Response] = {}
        self.mixed: Dict[Tuple[str, str], str] = {}
        self._prefetched: Dict[str, Response] = {}

    # -- utilities
    def log(self, message: str) -> None:
        if not self.quiet:
            with self._log_lock:
                print(message, flush=True)

    def is_internal(self, host: Optional[str]) -> bool:
        return host_matches(host, self.internal_domains)

    def is_trusted(self, host: Optional[str]) -> bool:
        return host_matches(host, self.trusted)

    def _request(self, url: str, method: str, max_body: int = 0) -> Response:
        return http_request(url, method, self.timeout, self.ua, max_body, self.ctx)

    # -- phase 0: reachability check (was the curl --head status check in broke.sh)
    def preflight(self) -> bool:
        resp = self._request(self.target, "GET", MAX_BODY)
        if resp.error_kind or resp.status >= 400 or resp.status == 0:
            reason = resp.error or "HTTP %d" % resp.status
            self.log(Colors.red("%s is not accessible (%s)" % (self.target, reason)))
            return False
        start = normalize_url(resp.url) or self.target
        self.start_url = start
        self._prefetched[start] = resp
        self._prefetched[self.target] = resp
        base = clean_domain(urlsplit(start).hostname or "")
        self.internal_domains = {base} | self.in_scope_extra
        self.log(Colors.green("%s is accessible" % self.target))
        if start != self.target:
            self.log(Colors.green("Redirected to: %s" % start))
        return True

    # -- phase 1: crawl internal pages
    def _fetch_page(self, url: str) -> Response:
        return self._prefetched.get(url) or self._request(url, "GET", MAX_BODY)

    def _add_link(self, url: str, kind: str, parent: str) -> bool:
        """Register a link; returns True if it is new."""
        known = self.links.get(url)
        if known:
            known.kinds.add(kind)
            is_new = False
        else:
            self.links[url] = Link(parent=parent, kinds={kind})
            is_new = True
        if kind in ("script", "resource") and url.startswith("http://") and parent.startswith("https://"):
            self.mixed.setdefault((url, parent), kind)
        return is_new

    def crawl(self) -> None:
        self.log("\n" + Colors.green("Crawling (depth=%d, threads=%d)" % (self.depth, self.threads)))
        seen = {self.start_url}
        frontier = [self.start_url]
        with cf.ThreadPoolExecutor(max_workers=self.threads) as pool:
            for level in range(self.depth + 1):
                room = self.max_pages - len(self.pages)
                if not frontier or room <= 0:
                    break
                batch = frontier[:room]
                next_frontier: List[str] = []
                for url, resp in zip(batch, pool.map(self._fetch_page, batch)):
                    self.pages[url] = resp
                    ctype = resp.header("Content-Type").lower()
                    final_host = urlsplit(resp.url).hostname
                    if not resp.ok or "html" not in ctype or not self.is_internal(final_host):
                        continue
                    charset = getattr(resp.headers, "get_content_charset", lambda: None)() or "utf-8"
                    text = resp.body.decode(charset, errors="replace")
                    for link, kind in extract_links(text, resp.url):
                        self._add_link(link, kind, url)
                        if (kind == "link" and level < self.depth and link not in seen
                                and self.is_internal(urlsplit(link).hostname)
                                and Path(urlsplit(link).path).suffix.lower() not in NON_PAGE_EXTENSIONS):
                            seen.add(link)
                            next_frontier.append(link)
                self.log("  level %d: %d page(s), %d link(s) known" % (level, len(batch), len(self.links)))
                frontier = next_frontier
        if frontier and len(self.pages) >= self.max_pages:
            self.log(Colors.yellow("  --max-pages (%d) reached; crawl truncated" % self.max_pages))

    # -- phase 2: check every discovered link
    def _check_link(self, url: str) -> Response:
        host = urlsplit(url).hostname or ""
        err = dns_lookup(host, self._dns_cache)
        if err:
            return Response(url=url, error_kind="dns", error=err)
        is_js = Path(urlsplit(url).path).suffix.lower() == ".js" and self.is_internal(host)
        want_body = is_js and self.js_secrets
        resp = self._request(url, "GET" if want_body else "HEAD", MAX_BODY if want_body else 0)
        # HEAD is often blocked or unimplemented; confirm failures with a real GET.
        if not want_body and (resp.status >= 400 or resp.error_kind in ("timeout", "connection", "other")):
            resp = self._request(url, "GET")
        return resp

    def check_links(self) -> Dict[str, Response]:
        results: Dict[str, Response] = dict(self.pages)
        todo = []
        for url in self.links:
            if url in results:
                continue
            if self.is_trusted(urlsplit(url).hostname):
                continue
            todo.append(url)
        self.log("\n" + Colors.green("Checking %d discovered link(s)" % len(todo)))
        with cf.ThreadPoolExecutor(max_workers=self.threads) as pool:
            for url, resp in zip(todo, pool.map(self._check_link, todo)):
                results[url] = resp
        return results

    # -- phase 3: turn raw results into findings
    def analyse(self, results: Dict[str, Response]) -> Dict[str, List[dict]]:
        findings: Dict[str, List[dict]] = {cat: [] for cat in CATEGORIES}

        def add(cat: str, url: str, parent: str = "", detail: str = "") -> None:
            findings[cat].append({"url": url, "found_on": parent, "detail": detail})

        for url, link in self.links.items():
            host = urlsplit(url).hostname
            if self.is_trusted(host):
                continue
            res = results.get(url)
            scope = "internal" if self.is_internal(host) else "external"
            if res is None:
                continue
            if res.error_kind == "dns":
                add("dns_failure", url, link.parent, "%s host does not resolve (%s)" % (scope, res.error))
            elif res.error_kind == "tls":
                add("tls_error", url, link.parent, res.error)
            elif res.error_kind:
                add("connection_error", url, link.parent, "%s: %s" % (res.error_kind, res.error))
            elif res.status == 404:
                add("broken_404", url, link.parent, scope)
            elif res.status == 410:
                add("broken_410", url, link.parent, scope)
            elif res.status == 403:
                add("forbidden_403", url, link.parent, scope)
            elif (res.ok and url.startswith("http://") and scope == "external"
                  and link.kinds & {"link", "form"}):
                final_https = res.url.startswith("https://")
                if not (final_https and res.header("Strict-Transport-Security")):
                    detail = "HTTPS without HSTS" if final_https else "stays on plain HTTP"
                    add("insecure_external_link", url, link.parent, detail)

        for (url, parent), kind in self.mixed.items():
            add("mixed_content", url, parent, "http %s on https page" % kind)

        seen_patterns: Dict[Tuple, dict] = {}
        for url, link in self.links.items():
            parts = urlsplit(url)
            if not self.is_internal(parts.hostname) or self.is_trusted(parts.hostname):
                continue
            params = parse_qsl(parts.query, keep_blank_values=True)
            if params:
                key = (parts.hostname, parts.path, tuple(sorted({k for k, _ in params})))
                if key in seen_patterns:
                    seen_patterns[key]["count"] += 1
                else:
                    seen_patterns[key] = {"url": url, "found_on": link.parent, "count": 1,
                                          "params": ", ".join(key[2])}
        for item in seen_patterns.values():
            add("fuzzable_url", item["url"], item["found_on"],
                "params: %s (%d variant%s)" % (item["params"], item["count"], "" if item["count"] == 1 else "s"))

        for url, link in self.links.items():
            parts = urlsplit(url)
            if not (self.is_internal(parts.hostname) and
                    (Path(parts.path).suffix.lower() == ".js" or "script" in link.kinds)):
                continue
            res = results.get(url)
            status = "HTTP %d" % res.status if res and res.status else (res.error if res else "unchecked")
            add("js_file", url, link.parent, status)
            if self.js_secrets and res and res.ok and res.body:
                text = res.body.decode("utf-8", errors="replace")
                for label, value in find_secrets(text):
                    add("js_secret", url, link.parent, "%s: %s" % (label, value))
        return findings

    def run(self) -> Optional[ScanResult]:
        started = dt.datetime.now().isoformat(timespec="seconds")
        self.log(Colors.yellow("\nTarget: %s" % self.target))
        if not self.preflight():
            return None
        self.crawl()
        results = self.check_links()
        findings = self.analyse(results)
        return ScanResult(self.target, self.start_url, started,
                          dt.datetime.now().isoformat(timespec="seconds"),
                          len(self.pages), len(self.links), findings)


# --------------------------------------------------------------------------- reporting
def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_") or "target"


def write_reports(result: ScanResult, out_root: Path) -> Path:
    host = urlsplit(result.start_url).hostname or "target"
    stamp = dt.datetime.now().strftime("%Y-%m-%d_%H%M%S")
    out_dir = out_root / ("%s_%s" % (safe_name(host), stamp))
    (out_dir / "findings").mkdir(parents=True, exist_ok=True)

    for cat, items in result.findings.items():
        if items:
            lines = ["%s\t%s\t%s" % (i["url"], i["found_on"], i["detail"]) for i in items]
            (out_dir / "findings" / (cat + ".txt")).write_text("\n".join(lines) + "\n", encoding="utf-8")

    (out_dir / "report.json").write_text(json.dumps({
        "tool": "broken-link-hijacking-scanner", "version": __version__,
        "target": result.target, "start_url": result.start_url,
        "started": result.started, "finished": result.finished,
        "pages_crawled": result.pages_crawled, "links_found": result.links_found,
        "counts": result.counts(), "findings": result.findings,
    }, indent=2), encoding="utf-8")

    (out_dir / "report.html").write_text(render_html(result), encoding="utf-8")
    return out_dir


def render_html(result: ScanResult) -> str:
    e = html.escape
    summary_rows = []
    sections = []
    for cat, (severity, title, desc) in CATEGORIES.items():
        items = result.findings.get(cat, [])
        summary_rows.append("<tr><td>%s</td><td class='sev-%s'>%s</td><td>%d</td></tr>"
                            % (e(title), e(severity.lower()), e(severity), len(items)))
        rows = "".join(
            "<tr><td><code>%s</code></td><td><code>%s</code></td><td>%s</td></tr>"
            % (e(i["url"]), e(i["found_on"]), e(i["detail"])) for i in items
        ) or "<tr><td colspan='3'>No findings.</td></tr>"
        sections.append(
            "<details><summary>%s <span class='sev-%s'>[%s]</span> - %d</summary>"
            "<p>%s</p><table><tr><th>URL</th><th>Found on</th><th>Detail</th></tr>%s</table></details>"
            % (e(title), e(severity.lower()), e(severity), len(items), e(desc), rows)
        )
    return """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Broken Link Hijacking Report - {target}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;color:#222}}
table{{border-collapse:collapse;width:100%;margin:.5rem 0}}
td,th{{border:1px solid #ddd;padding:6px 10px;text-align:left;word-break:break-all;font-size:14px}}
th{{background:#f3f3f3}} summary{{cursor:pointer;background:#555;color:#fff;padding:12px;margin-top:8px}}
details p{{margin:.5rem 0}} code{{font-size:13px}}
.sev-high{{color:#c0392b;font-weight:bold}} .sev-medium{{color:#d68910;font-weight:bold}}
.sev-low{{color:#2471a3}} .sev-info{{color:#707b7c}} summary .sev-high,summary .sev-medium,summary .sev-low,summary .sev-info{{color:#fff}}
</style></head><body>
<h1>Broken Link Hijacking Report</h1>
<p><b>Target:</b> {target}<br><b>Final URL:</b> {start}<br>
<b>Scanned:</b> {started} &rarr; {finished}<br>
<b>Pages crawled:</b> {pages} &middot; <b>Links found:</b> {links}</p>
<h2>Summary</h2>
<table><tr><th>Category</th><th>Severity</th><th>Count</th></tr>{summary}</table>
<h2>Details</h2>{sections}
<p><small>Generated by broken-link-hijacking-scanner v{version}. DNS and HTTP results can be
transient - verify every finding manually before reporting.</small></p>
</body></html>""".format(
        target=e(result.target), start=e(result.start_url), started=e(result.started),
        finished=e(result.finished), pages=result.pages_crawled, links=result.links_found,
        summary="".join(summary_rows), sections="".join(sections), version=__version__)


# --------------------------------------------------------------------------- CLI
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="blh_scanner.py",
        description="Broken link hijacking scanner: find dangling domains, broken external links, "
                    "mixed content, fuzzable URLs and JS secrets on sites you are authorised to test.")
    p.add_argument("url", nargs="?", help="target URL or hostname (https:// is assumed if omitted)")
    p.add_argument("-l", "--targets", type=Path, help="file with one target per line (# comments allowed)")
    p.add_argument("-d", "--depth", type=int, default=2, help="crawl depth, 0 = start page only (default: 2)")
    p.add_argument("-t", "--threads", type=int, default=20, help="concurrent workers (default: 20)")
    p.add_argument("--timeout", type=float, default=15.0, help="per-request timeout in seconds (default: 15)")
    p.add_argument("--max-pages", type=int, default=500, help="maximum internal pages to crawl (default: 500)")
    p.add_argument("-o", "--output", type=Path, default=Path("results"), help="output directory (default: results)")
    p.add_argument("--trusted", type=Path, default=SCRIPT_DIR / "config" / "trusted_domains.txt",
                   help="domains to skip when checking outbound links")
    p.add_argument("--in-scope", type=Path, default=SCRIPT_DIR / "config" / "in_scope_domains.txt",
                   help="extra first-party domains to treat as internal")
    p.add_argument("--no-js-secrets", action="store_true", help="skip the JavaScript secret scan")
    p.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    p.add_argument("--user-agent", default=DEFAULT_UA, help="User-Agent header to send")
    p.add_argument("-q", "--quiet", action="store_true", help="suppress progress output")
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    raw_targets = ([args.url] if args.url else []) + read_list(args.targets)
    if not raw_targets:
        parser.error("provide a URL or --targets FILE")
    if args.depth < 0 or args.threads < 1 or args.max_pages < 1:
        parser.error("--depth must be >= 0, --threads and --max-pages must be >= 1")
    try:
        targets = [normalize_target(t) for t in raw_targets]
    except ValueError as exc:
        parser.error(str(exc))

    if not args.quiet:
        print(Colors.yellow("Only scan systems you own or have explicit written permission to test."))
    trusted, in_scope = read_list(args.trusted), read_list(args.in_scope)

    exit_code = 0
    for target in targets:
        scanner = Scanner(target, depth=args.depth, threads=args.threads, timeout=args.timeout,
                          max_pages=args.max_pages, user_agent=args.user_agent, trusted=trusted,
                          in_scope=in_scope, js_secrets=not args.no_js_secrets,
                          verify_tls=not args.insecure, quiet=args.quiet)
        result = scanner.run()
        if result is None:
            exit_code = 1
            continue
        out_dir = write_reports(result, args.output)
        if not args.quiet:
            print("\n" + Colors.green("Findings"))
            for cat, count in result.counts().items():
                if count:
                    print("  %-26s %d" % (CATEGORIES[cat][1], count))
            print(Colors.green("Report written to %s" % out_dir.resolve()))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
