# 🛡️ Argus Header

> Fast, lightweight HTTP security header analyzer built for developers, security engineers, and penetration testers.

![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)
![Version](https://img.shields.io/badge/version-v1.3.0-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

Argus Header is a command-line tool that analyzes HTTP response headers and identifies common security misconfigurations, information leakage, and HTTP security best-practice issues. It scores each target from 0–100 with a letter grade and exports reports as JSON, Markdown, or HTML.

---

## Browser dashboard

Install Argus Header in a virtual environment and start the local app.

```sh
python -m pip install --upgrade argus-header
argus-header --web
```

Choose a mode in the local dashboard.

| Mode | What you can do |
| --- | --- |
| **Analyze** | Enter a public URL you manage, review the response and save a JSON report. |
| **Open report** | Choose an Argus JSON file, then select a target from a batch to review the recorded score and findings. |
| **Compare reports** | Choose baseline and current files. Optionally set CI limits, then choose Compare. Select a target in the overview to inspect its context and violations. Copy the command and substitute your file paths. Review score changes, new and resolved findings, and added or removed targets. Select **Download comparison** for the complete CLI-compatible JSON. |

Combine severity, category and text filters to narrow findings. Search matches rule IDs and titles. Filtering changes only the displayed rows. Scores, totals and downloads stay complete.

Each saved file can contain one successful scan or a batch up to 5 MiB. Saved files stay in memory on your computer. The dashboard does not contact the recorded targets. Use **Clear** to reset, or press Ctrl+C in the terminal to stop the server.

For a fixed port without launching a browser, run `argus-header --web --port 8765 --no-browser` and open the printed URL.

See the [browser and connection guide](docs/BROWSER.md) for the fields, CORS checks and limits.

# ✨ Features

## HTTP Request Engine

- ✅ GET & HEAD request support
- ✅ Configurable request timeout
- ✅ Redirect handling
- ✅ Retry mechanism
- ✅ Multiple URL scanning
- ✅ Parallel scanning

## Security Analysis

Detects missing security headers including:

- Content-Security-Policy (CSP)
- Strict-Transport-Security (HSTS)
- X-Frame-Options
- X-Content-Type-Options

## Security Score & Grade

- Security Score from 0–100
- Letter Grade from A–F
- Risk level and penalty breakdown
- Stable rule IDs for every finding (e.g. `SEC-001`, `COOKIE-002`)

## Cookie Analysis

Analyzes `Set-Cookie` attributes:

- Secure flag (MEDIUM)
- HttpOnly flag (MEDIUM)
- SameSite attribute (LOW)

## Information Leakage Detection

Detects exposed:

- Server
- X-Powered-By

## CORS Analysis

Detects:

- Wildcard `Access-Control-Allow-Origin: *`

## Performance Checks

Analyzes:

- Cache-Control

## Reports

- Rich CLI output
- Detailed `--verbose` mode
- JSON report export (enhanced v0.8 schema)
- SARIF 2.1.0 report export
- Markdown report export
- HTML report export (self-contained, escaped)
- Cyberpunk-style HTML report export (`--report`)
- Severity levels
- Security recommendations
- CI/CD gating (`--fail-on`, `--min-score`)
- YAML configuration support (`--config`)

---

## Terminal detail controls

- A standard scan includes a compact score, grade and risk.
- `--score` expands the score into category points and severity totals.
- `--verbose` adds the scan ID, timestamp, request settings, final URL, duration, response headers and finding totals. Headers can contain sensitive values.
- Combine both flags for a detailed review. JSON and SARIF stdout remain machine-readable.

---

# 📦 Installation

## Install from PyPI

```bash
pip install argus-header
```

Verify installation:

```bash
argus-header --version
```

Expected output:

```text
Argus Header 1.3.0
```

---

## Install from Source

```bash
git clone https://github.com/heyshreee/argus-header.git

cd argus-header

python -m venv .venv
```

### Windows

```powershell
.venv\Scripts\activate
```

### Linux / macOS

```bash
source .venv/bin/activate
```

Install:

```bash
pip install -e .
```

---

# 🚀 Usage

Basic Scan

```bash
argus-header https://example.com
```

HEAD Request

```bash
argus-header https://example.com --method HEAD
```

Verbose Report

```bash
argus-header https://example.com --verbose
```

Custom Timeout

```bash
argus-header https://example.com --timeout 5
```

Multiple URLs

```bash
argus-header https://google.com https://github.com --parallel
```

Disable Redirects

```bash
argus-header https://example.com --no-redirect
```

Export JSON

```bash
argus-header https://example.com --json report.json
```

Security Score & Grade

```bash
argus-header https://example.com --score
```

Export Markdown Report

```bash
argus-header https://example.com --markdown report.md
```

Export HTML Report

```bash
argus-header https://example.com --html report.html
```

All Export Formats Together

```bash
argus-header https://example.com \
    --score \
    --json report.json \
    --markdown report.md \
    --html report.html
```

Export SARIF Report

```bash
argus-header https://example.com --sarif report.sarif
argus-header https://example.com --sarif          # stdout
```

Export Cyberpunk-style HTML Report

```bash
argus-header https://example.com --report report.html
```

CI/CD Gating

```bash
argus-header https://example.com --fail-on high
argus-header https://example.com --min-score 80
```

### Validate configuration offline

```yaml
# .argus.yml
target:
  method: GET
  timeout: 10
  redirects: true
rules:
  cookies: true
  cors: true
policy:
  minimum_score: 80
  fail_on: high
```

```bash
argus-header check-config
argus-header check-config .argus.yml
argus-header https://example.com --config .argus.yml
```

Without a path, Argus checks the current directory for `.argus.yml`, `.argus.yaml`, then `.argus.json`. The check command exits 0 for a valid file and 2 for a missing or invalid file. Scans can run without a config. Invalid files stop a scan before any request. Explicit CLI values override valid file settings.

| Section | Allowed keys and values |
| --- | --- |
| `target` | `method` is GET or HEAD, `timeout` is a positive integer in seconds, `redirects` is a boolean. |
| `rules` | Use booleans for `csp`, `cors`, `cookies`, `hsts`, `cache`, `cross_origin`, `referrer`, `permissions` and `base_headers`. |
| `policy` | `minimum_score` is an integer from 0 to 100. `fail_on` accepts critical, high, medium, low or none. |

**Upgrading from 1.1.0** — remove unknown and duplicate keys, use unquoted booleans, put rules at the top level and select output files with CLI flags. Previously ignored fields such as `output` now produce an error.

### Compare saved reports in CI

Save a baseline and a current report using the same rule configuration. The comparison runs offline. Reports downloaded from the local dashboard work too.

```bash
argus-header diff before.json after.json
argus-header diff before.json after.json --json
argus-header diff before.json after.json --fail-on-new high --max-score-drop 5 --json changes.json
```

The last command fails if any target adds a high or critical finding or loses more than five points. A fall from 90 to 85 passes the score check. A fall to 84 fails. Existing findings do not trigger the new-finding check.

| Option | Behavior |
| --- | --- |
| `--json` | Print one JSON document to stdout, without a banner. |
| `--json FILE` | Save the comparison and keep the terminal summary. Use a separate output file. |
| `--fail-on-new LEVEL` | Check new findings at or above `low`, `medium`, `high` or `critical`. |
| `--max-score-drop N` | Allow a decrease of up to N points per target, from 0 to 100. |

**Batch comparisons.** Each input can be a report object or a nonempty JSON array. To save an array, redirect multi-target JSON stdout to a file, for example `argus-header https://example.com https://example.org --json > before.json`. Compare reports by exact `scan.target`, even when input order changes. Informational comparisons list added and removed targets. With either gate enabled the target sets must match.

**Exit codes.** A valid comparison returns `0` unless a gate fails (`1`). Invalid inputs or output errors return `2` with a diagnostic on stderr. Failed scans, duplicate targets and inputs without a shared target are invalid.

**Comparison context.** Each matched target records whether the request method, tool version and each known rule setting are matching, changed or unavailable. Missing settings are never inferred. A score increase can reflect disabled rules. Context does not change gates or scores. The top-level `policy` records the chosen limits or is null for an informational comparison.

The JSON result includes `passed`, `comparisons`, `added_targets` and `removed_targets`. Each comparison contains scores, delta, posture, new and fixed findings and violations. Findings match by rule ID and evidence, falling back to issue or title. A change in evidence can count as a fix and a new finding. A severity-only change does not create a new finding.

### Other commands

Display Version

```bash
argus-header --version
```

Display Help

```bash
argus-header --help
```

---

# ⚙️ Command Line Options

| Option | Description |
|---------|-------------|
| `--method` | HTTP Method (GET / HEAD) |
| `--timeout` | Request timeout |
| `--parallel` | Scan multiple URLs concurrently |
| `check-config [FILE]` | Validate settings without a scan |
| `--config FILE` | Load a .argus.yml configuration file |
| `--json [FILE]` | Save report as JSON (v0.8 schema); stdout when FILE omitted |
| `--sarif [FILE]` | Save a SARIF 2.1.0 report; stdout when FILE omitted |
| `--report FILE` | Save a cyberpunk-style HTML security report |
| `--score` | Display the Security Score 2.0 breakdown and grade |
| `--fail-on` | CI mode: fail the build on findings at/above severity (critical/high/medium/low/none) |
| `--min-score N` | CI mode: fail the build when the score is below N |
| `--markdown FILE` | Save a Markdown security report |
| `--html FILE` | Save a legacy HTML security report |
| `--no-redirect` | Disable redirect following |
| `diff` | Compare two JSON reports (`argus-header diff before.json after.json`) |
| `--verbose` | Display detailed scan report |
| `--version` | Display tool version |
| `--help` | Show help information |

---

# 📋 Example Output

```code
$ argus-header https://example.com --score

   ___                             
  / _ | _______ _____ _____ _____  
 / __ |/ __/ _ `/ // (_-</(_-<(_-<  
/_/ |_/_/  \_, /\_,_/___/___/___/  
            /_/                    

 ARGUS-HEADER v1.3.0
 DEEP SECURITY ANALYSIS

 Argus Header
 HTTP Header Security Analyzer

Version: 1.3.0

╭──────── Scan Summary ────────╮
│ Target: https://example.com/ │
│ Status: 200                  │
│ Headers Found: 11            │
╰──────────────────────────────╯
                                     Analysis Findings                                     
┏━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity     ┃ Issue                     ┃ Risk                      ┃ Recommendation            ┃
┡━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ HIGH         │ Missing                   │ XSS (Cross-Site           │ Add a                     │
│              │ Content-Security-Policy   │ Scripting) attacks are    │ 'Content-Security-Policy' │
│              │                           │ easier to exploit.        │ header defining allowed   │
│              │                           │                           │ content sources.          │
│ HIGH         │ Missing                   │ Susceptible to            │ Add                       │
│              │ Strict-Transport-Security │ Man-in-the-Middle (MITM)  │ 'Strict-Transport-Securi… │
│              │                           │ protocol downgrade        │ max-age=63072000;         │
│              │                           │ attacks.                  │ includeSubDomains'.       │
│ HIGH         │ Missing X-Frame-Options   │ Vulnerable to             │ Add 'X-Frame-Options:     │
│              │                           │ Clickjacking attacks.     │ DENY' or 'SAMEORIGIN'.    │
│ MEDIUM       │ Missing                   │ Browsers may MIME-sniff   │ Add                       │
│              │ X-Content-Type-Options    │ the response body,        │ 'X-Content-Type-Options:  │
│              │                           │ leading to XSS.           │ nosniff'.                 │
│ LOW          │ Server Header Leaked:     │ Reveals server            │ Configure server to       │
│              │ cloudflare                │ technology, helping       │ suppress or obfuscate the │
│              │                           │ attackers verify CVEs.    │ 'Server' header.          │
│ LOW          │ Missing Cache-Control     │ Browser may not cache     │ Add 'Cache-Control'       │
│              │ Header                    │ resources efficiently,    │ header (e.g.,             │
│              │                           │ slowing load times.       │ max-age=3600).            │
└──────────────┴───────────────────────────┴───────────────────────────┴───────────────────────────┘

Tip: Run with --verbose to view detailed scan information.
╭─ Security Score 2.0 ─────────────╮
│ Overall: 27/100          Grade F │
│ Content:    4/25                 │
│ Transport:  0/20                 │
│ Browser:    4/25                 │
│ Isolation:  10/15                │
│ Cookies:    8/15                 │
│ Risk: HIGH                       │
╰──────────────────────────────────╯
```

---

# 🔐 Security Analysis

The v0.8 engine runs **9 rule families** over the response headers:

- Content-Security-Policy (CSP)
- Cross-Origin Resource Sharing (CORS)
- Cookies (Secure, HttpOnly, SameSite, domain/path)
- HTTP Strict Transport Security (HSTS)
- Cache-Control
- Cross-Origin Policies (COOP / COEP / CORP)
- Referrer-Policy
- Permissions-Policy
- Base Security Headers (X-Frame-Options, X-Content-Type-Options, Server/X-Powered-By leaks)

---

# 📁 Project Structure

```text
argus-header/

src/
└── argus_header/
    ├── __init__.py
    ├── __main__.py
    ├── cli.py                # argument parsing & orchestration (v0.8)
    ├── scanner.py            # v0.8 scan pipeline
    ├── config_loader.py      # YAML config (.argus.yml)
    ├── requester.py          # HTTP fetch engine (retries, redirects)
    ├── analyzer.py           # legacy rule engine
    ├── cookies.py            # legacy Set-Cookie analysis
    ├── scorer.py             # legacy score / grade engine
    ├── reporter.py           # legacy terminal output
    ├── markdown.py           # Markdown report renderer
    ├── html_report.py        # legacy HTML report renderer
    ├── verbose.py            # 15-section detailed report
    ├── schemas.py            # Pydantic models for the API layer
    ├── utils.py              # URL normalization
    ├── engine/               # rules engine + scoring
    │   ├── rules.py          # rule registration & orchestration
    │   ├── findings.py       # structured finding model
    │   ├── policy.py         # CI/CD gate evaluation
    │   ├── scoring.py        # Security Score 2.0
    │   └── references.py     # reference documentation links
    ├── analyzers/            # per-header deep analyzers
    │   ├── csp.py  cors.py  cookies.py  hsts.py  cache.py
    │   ├── cross_origin.py  referrer.py  permissions.py
    │   └── base_headers.py
    ├── output/               # report renderers
    │   ├── json_report.py    # JSON 0.8 renderer
    │   ├── sarif.py          # SARIF 2.1.0 renderer
    │   ├── html_report.py    # cyberpunk HTML renderer
    │   └── terminal.py       # Rich terminal output
    ├── diff/                 # scan report comparison
    │   └── scanner_diff.py
    └── models/               # dataclasses (finding, report, config)

api.py                     # FastAPI service (GET/POST /analyze)
frontend/                  # vanilla JS dashboard with score panel & exports
tests/
docs/

README.md
CHANGELOG.md
CONTRIBUTING.md
LICENSE
pyproject.toml
```

---

# Release highlights

## v1.3.0 — Current release

Inspect comparison context, navigate batches and preview CI limits in the local dashboard. See the [comparison guide](docs/BROWSER.md#comparison-review).

## v1.2.0 — Saved reports

Open and compare saved batches in the browser, filter findings and download comparison JSON. Validate configuration offline and control terminal detail with `--score` and `--verbose`.

## v1.1.0 — Offline comparisons

Compare saved reports across deployments, export the changes as JSON and set optional build checks for new findings or falling scores.

## ✅ v0.9.0 — CLI fixes

- Explicit request flags take precedence over configuration files.
- Use `--fail-on none` to disable severity checks. A configured minimum score still applies.
- For multiple targets, `--json scan.json` writes `scan-1.json`, `scan-2.json` and so on in input order. All file export formats use this convention.
- With no filename, `--json` writes one object for a single target or an array for multiple targets. `--sarif` writes one document with one run per target. Only one format can use stdout per command.

## v1.0.0 — Browser dashboard

- Local browser dashboard with summary, expandable findings and JSON download
- TLS version, cipher and application protocol
- Peer certificate identity, issuer, validity window and expiry reminders
- HTTP/2 negotiation and HTTP/1.1 fallback reporting
- CORS origin, credential and response-header consistency checks

---

# 💻 Development

Clone the repository:

```bash
git clone https://github.com/heyshreee/argus-header.git

cd argus-header
```

### One-shot bootstrap (recommended)

Creates `.venv`, installs the package (with its `[api]` extra) and all
runtime + dev requirements, then runs tests and static checks to verify:

```bash
python bootstrap.py
```

### Manual setup

```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# Linux / macOS
source .venv/bin/activate

pip install -e ".[api]"
pip install -r requirements.txt -r requirements-dev.txt
```

Run:

```bash
argus-header https://example.com
```

Run verbose mode:

```bash
argus-header https://example.com --verbose
```

Run the test suite and static checks:

```bash
pytest tests/ -v
ruff check src/ tests/
black --check src/ tests/
mypy src/
```

---

# 🤝 Contributing

Contributions are welcome.

1. Fork the repository.

2. Create a feature branch.

```bash
git checkout -b feature/my-feature
```

3. Commit your changes.

```bash
git commit -m "feat: add awesome feature"
```

4. Push your branch.

```bash
git push origin feature/my-feature
```

5. Open a Pull Request.

Please read **CONTRIBUTING.md** before submitting major changes.

---

# 📄 License

Released under the MIT License.

See the `LICENSE` file for details.

---

# 👨‍💻 Author

**Sriram**

GitHub: https://github.com/heyshreee

PyPI: https://pypi.org/project/argus-header/

---

# ⚠️ Disclaimer

Argus Header is intended for defensive security, security auditing, learning, and authorized penetration testing only.

Only scan systems that you own or have explicit permission to assess.

The author is not responsible for misuse of this software.