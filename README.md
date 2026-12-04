# Broken Link Hijacking Scanner

**Find dangling domains, subdomain takeover candidates, broken external links, mixed content and exposed JavaScript secrets - from a single crawl.**

`broken-link-hijacking-scanner` is a zero-dependency Python 3 tool for application security testers, bug bounty hunters and red teams. It crawls a web application you are authorised to test, checks every link it finds, and produces an HTML + JSON report of anything an attacker could abuse.

> **Use responsibly.** Only scan systems you own or have explicit written permission to test.

## Why broken link hijacking matters

When a page links to a domain, subdomain or external resource that no longer exists, an attacker can register or claim it and serve content to your users: phishing pages, malicious JavaScript, SEO spam or session theft. This tool automates the reconnaissance step of finding those links (OWASP: *Insecure external references*, CWE-1104 / CWE-829, subdomain takeover, link rot).

## Features

| Check | What it finds | Why it matters |
| --- | --- | --- |
| **Dangling DNS** | Links to hostnames that do not resolve (internal subdomains and external domains) | Broken link hijacking and subdomain takeover candidates |
| **Broken links** | 404 / 410 / 403 responses | Link rot, reclaimable social or SaaS handles, bot-protection hints |
| **Connection and TLS errors** | Refused / timed-out connections, invalid certificates | Dead infrastructure that needs a manual look |
| **Mixed content** | `http://` scripts, images, frames and stylesheets on `https://` pages | Content injection and downgrade risk |
| **Missing HSTS** | Outbound `http://` links whose final response has no `Strict-Transport-Security` | Weak transport security on third-party destinations |
| **Fuzzable URLs** | First-party URLs with query parameters, grouped by endpoint and parameter names | Ready-made input for DAST, `ffuf`, `sqlmap`, `dalfox` |
| **JavaScript inventory and secret scan** | First-party `.js` files, scanned for AWS / Google / GitHub / Slack / Stripe keys, JWTs, private keys and hard-coded credentials (values redacted) | Leaked credentials and hidden endpoints |

Other design points: multi-threaded crawling, configurable depth and page cap, multi-target mode, trusted-domain allow-list, HTML report with escaped output (safe to open even if the target is hostile), and machine-readable JSON.

## Install

Requires Python 3.8+ and nothing else (standard library only).

```bash
git clone https://github.com/void010/broken-link-hijacking-scanner.git
cd broken-link-hijacking-scanner
python blh_scanner.py --help
```

## Usage

```bash
# Scan one target (depth 2, 20 threads - the defaults)
python blh_scanner.py https://example.com

# Deeper crawl with more workers and a custom output folder
python blh_scanner.py example.com -d 3 -t 40 -o ./reports

# Scan a list of targets (one per line, # comments allowed)
cp targets.example.txt targets.txt
python blh_scanner.py --targets targets.txt

# Skip the JavaScript secret scan, ignore TLS errors on the target itself
python blh_scanner.py https://staging.example.com --no-js-secrets --insecure
```

### Options

| Option | Default | Description |
| --- | --- | --- |
| `url` | - | Target URL or hostname (`https://` is assumed when omitted) |
| `-l, --targets FILE` | - | File with one target per line |
| `-d, --depth N` | `2` | Crawl depth. `0` parses only the start page; links beyond the depth are still checked, just not crawled |
| `-t, --threads N` | `20` | Concurrent workers |
| `--timeout SECONDS` | `15` | Per-request timeout |
| `--max-pages N` | `500` | Upper bound on internal pages crawled |
| `-o, --output DIR` | `results` | Output directory |
| `--trusted FILE` | `config/trusted_domains.txt` | Domains skipped when checking outbound links |
| `--in-scope FILE` | `config/in_scope_domains.txt` | Extra first-party domains treated as internal |
| `--no-js-secrets` | off | Disable the JavaScript secret scan |
| `--insecure` | off | Do not verify TLS certificates |
| `--user-agent UA` | `BLH-Scanner/2.0` | Custom User-Agent |
| `-q, --quiet` | off | Suppress progress output |

Exit codes: `0` scan completed, `1` at least one target was unreachable, `2` invalid arguments.

### Scope rules

* The target's own domain (ignoring a leading `www.`) **and all of its subdomains** are *internal*. Add more first-party domains in `config/in_scope_domains.txt`.
* Everything else is *external*: it is checked but never crawled.
* Domains in `config/trusted_domains.txt` (and their subdomains) are skipped entirely - this keeps noise and bot-blocking from big platforms out of your report. Matching is on label boundaries, so `google.com` covers `www.google.com` but not `notgoogle.com`.

## Output

Each run creates `results/<host>_<YYYY-MM-DD_HHMMSS>/`:

```
report.html            human-readable report with collapsible sections per category
report.json            full machine-readable results
findings/<category>.txt  tab-separated "url<TAB>found_on<TAB>detail", ready for xargs / other tools
```

Categories: `dns_failure`, `js_secret`, `connection_error`, `mixed_content`, `broken_404`, `broken_410`, `tls_error`, `insecure_external_link`, `forbidden_403`, `fuzzable_url`, `js_file`.

Example console output (illustrative numbers):

```
Target: https://example.com/
https://example.com/ is accessible

Crawling (depth=2, threads=20)
  level 0: 1 page(s), 14 link(s) known
  level 1: 9 page(s), 63 link(s) known

Checking 41 discovered link(s)

Findings
  Domains that do not resolve   2
  Broken links - 404 Not Found  5
  Fuzzable internal URLs        7
Report written to /home/user/results/example.com_2026-12-04_150413
```

## Verifying findings

Treat every result as a lead, not a verdict:

1. **`dns_failure`** - re-check with `dig +short <host>` / `dig NS <domain>`. If the domain is unregistered, or a CNAME points at an unclaimed cloud resource (S3, GitHub Pages, Azure, Heroku...), it is a takeover candidate.
2. **`broken_404` on social or SaaS links** - check whether the account or handle name is free to register.
3. **`forbidden_403`** and **`connection_error`** often come from bot protection or rate limiting; open the URL in a browser.
4. **`js_secret`** - the matched value is redacted in the report; fetch the file yourself to confirm the secret is live before reporting.

## How it works

1. **Reachability check** - GET the target, follow redirects, and fix the in-scope domain from the final URL.
2. **Crawl** - breadth-first, threaded, parses `a`, `area`, `form`, `link`, `script`, `img`, `iframe`, `source`, `video`, `audio`, `embed` and `object` references and honours `<base href>`.
3. **Check** - DNS-resolve every host, then `HEAD` each link (falling back to `GET` when `HEAD` is blocked or fails).
4. **Analyse** - classify results, detect mixed content, group fuzzable URLs, scan JavaScript.
5. **Report** - write HTML, JSON and text outputs.

## Limitations

* Static HTML only: links injected by client-side JavaScript are not discovered (pair with a headless-browser crawler for SPAs).
* A DNS failure can be transient or caused by your local resolver; temporary resolver errors (`EAI_AGAIN`) are ignored, but always re-verify.
* The crawler does not authenticate or submit forms.
* Secret patterns favour precision over recall.

## Development

```bash
python -m unittest discover tests -v
```

The tests run fully offline against a local fixture server.

## Migrating from `external_check`

This project is the rewrite of the original `external_check` shell scripts. Behaviour that changed:

| Old | New |
| --- | --- |
| `broke.sh <url> <depth> <threads>` (needed a `tools/linkchecker/linkchecker` binary that was not in the repo) | `python blh_scanner.py <url> -d <depth> -t <threads>` - no external dependencies |
| `for.sh` looping over a missing `targ.txt` | `--targets targets.txt` (template in `targets.example.txt`) |
| `extern_dom.txt` + `white_dom.txt` (substring `grep -f`, so `google.com` also matched `notgoogle.com`; `yahoo.co` typo) | merged into `config/trusted_domains.txt`, matched on domain boundaries |
| `intern_dom.txt` (empty, unused) | `config/in_scope_domains.txt` |
| Fragile `awk NR % 3` parsing of linkchecker text output | Structured results from the crawler itself |
| HTML report with unescaped URLs and absolute local paths | Escaped HTML, relative output folder, plus JSON |
| "Secret finder" left as a TODO | Built-in JS secret scan |
| `exit 1` on any 403/5xx start page | Clear reachability check with exit codes |

## License

Add a `LICENSE` file of your choice (MIT is a common default for security tooling).

---

**Keywords:** broken link hijacking, broken link checker, dangling DNS, subdomain takeover scanner, link hijacking, external link audit, mixed content detection, HSTS check, JavaScript secret scanner, web application security, appsec, bug bounty recon, OWASP, penetration testing tool.
