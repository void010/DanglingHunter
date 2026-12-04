"""Offline tests: a local fixture site stands in for a real target (python -m unittest discover tests)."""
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import blh_scanner as blh  # noqa: E402

PAGES = {
    "/": ('<html><body><a href="/about">about</a> <a href="/missing">gone</a>'
          '<a href="/search?q=1&page=2">s</a> <a href="/search?q=2&page=3">s2</a>'
          '<script src="/app.js"></script>'
          '<a href="http://dangling-subdomain-blh-test.invalid/x">ext</a>'
          '<a href="https://www.google.com/">trusted</a><a href="mailto:a@b.c">m</a></body></html>'),
    "/about": '<html><body><a href="/deep">deep</a></body></html>',
    "/deep": '<html><body><a href="/deeper">deeper</a></body></html>',
    "/deeper": "<html><body>too deep</body></html>",
    "/search": "<html><body>search</body></html>",
    "/app.js": 'var cfg = {key: "AKIAIOSFODNN7EXAMPLE"};',
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        body = PAGES.get(path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        ctype = "application/javascript" if path.endswith(".js") else "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body.encode())

    do_HEAD = do_GET  # noqa: N815

    def log_message(self, *args):
        pass


class PureFunctionTests(unittest.TestCase):
    def test_host_matches_requires_label_boundary(self):
        self.assertTrue(blh.host_matches("www.google.com", ["google.com"]))
        self.assertTrue(blh.host_matches("google.com", ["google.com"]))
        self.assertFalse(blh.host_matches("notgoogle.com", ["google.com"]))

    def test_normalize_url(self):
        self.assertEqual(blh.normalize_url("HTTP://Example.COM:80/a b#frag"), "http://example.com/a%20b")
        self.assertIsNone(blh.normalize_url("mailto:a@b.c"))
        self.assertIsNone(blh.normalize_url("javascript:alert(1)"))

    def test_extract_links_respects_base_and_skips_preconnect(self):
        doc = ('<base href="/sub/"><a href="x">1</a><link rel="preconnect" href="https://cdn.example">'
               '<img src="http://e.com/i.png">')
        links = blh.extract_links(doc, "https://site.test/page")
        self.assertIn(("https://site.test/sub/x", "link"), links)
        self.assertIn(("http://e.com/i.png", "resource"), links)
        self.assertFalse(any("cdn.example" in u for u, _ in links))

    def test_secret_detection_is_redacted(self):
        hits = blh.find_secrets('x = "AKIAIOSFODNN7EXAMPLE"')
        self.assertEqual(hits, [("AWS access key ID", "AKIA...LE")])

    def test_html_report_escapes_untrusted_values(self):
        findings = {cat: [] for cat in blh.CATEGORIES}
        findings["dns_failure"].append({"url": "http://x/<script>alert(1)</script>", "found_on": "", "detail": ""})
        result = blh.ScanResult("t", "t", "s", "f", 1, 1, findings)
        self.assertNotIn("<script>alert(1)</script>", blh.render_html(result))


class EndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def scan(self, depth=2):
        scanner = blh.Scanner("http://127.0.0.1:%d/" % self.port, depth=depth, threads=4,
                              timeout=5, trusted=["google.com"], quiet=True)
        result = scanner.run()
        self.assertIsNotNone(result)
        return result

    def urls(self, result, category):
        return [f["url"] for f in result.findings[category]]

    def test_findings(self):
        result = self.scan()
        base = "http://127.0.0.1:%d" % self.port
        self.assertEqual(self.urls(result, "broken_404"), [base + "/missing"])
        self.assertEqual(self.urls(result, "dns_failure"), ["http://dangling-subdomain-blh-test.invalid/x"])
        self.assertEqual(len(result.findings["fuzzable_url"]), 1)  # same endpoint + params grouped
        self.assertIn("2 variants", result.findings["fuzzable_url"][0]["detail"])
        self.assertEqual(self.urls(result, "js_file"), [base + "/app.js"])
        self.assertIn("AWS access key ID", result.findings["js_secret"][0]["detail"])
        self.assertFalse(any("google.com" in u for c in result.findings.values() for u in [f["url"] for f in c]))

    def test_depth_limits_crawl(self):
        base = "http://127.0.0.1:%d" % self.port
        scanner = blh.Scanner(base + "/", depth=1, threads=2, timeout=5, quiet=True)
        scanner.run()
        self.assertIn(base + "/about", scanner.pages)      # level 1: crawled
        self.assertIn(base + "/deep", scanner.links)       # discovered on /about ...
        self.assertNotIn(base + "/deep", scanner.pages)    # ... but not crawled
        self.assertNotIn(base + "/deeper", scanner.links)  # so its links are never seen

    def test_unreachable_target_returns_none(self):
        scanner = blh.Scanner("http://127.0.0.1:9/", timeout=2, quiet=True)
        self.assertIsNone(scanner.run())

    def test_cli_writes_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = blh.main(["http://127.0.0.1:%d/" % self.port, "-o", tmp, "-q", "-t", "4"])
            self.assertEqual(code, 0)
            report = next(Path(tmp).glob("*/report.json"))
            data = json.loads(report.read_text())
            self.assertEqual(data["counts"]["broken_404"], 1)
            self.assertTrue((report.parent / "report.html").is_file())
            self.assertTrue((report.parent / "findings" / "broken_404.txt").is_file())


if __name__ == "__main__":
    unittest.main()
