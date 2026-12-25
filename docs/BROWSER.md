# Browser and connection guide

## Run the dashboard

Use Python 3.9 or later in a virtual environment.

```sh
python -m pip install --upgrade argus-header
argus-header --web
```

The command binds to 127.0.0.1 on a free port, prints the URL and opens your default browser. If a browser is unavailable, copy the printed URL into a browser on the same machine. Use `--no-browser` to suppress launch and `--port 8765` to select a port. An occupied port produces a CLI error. Closing the tab leaves the process running. Stop it with Ctrl+C.

The app ships inside the wheel and loads its own CSS and JavaScript. It needs neither a separate frontend nor the API extra. Web mode accepts its own options only. Use the ordinary CLI for parallel requests, config files, redirect following, private sites and CI gates.

## Review a response

1. Enter a public HTTP or HTTPS URL you manage. A bare hostname defaults to HTTPS.
2. Select **Analyze**. The local Python process makes the request. The dashboard stops at a redirect so the status and findings describe that response.
3. Read the score and severity totals. Expand findings for the rule ID, evidence and recommendation. Check the connection and certificate alongside them.
4. Expand **Response headers** or select **Save JSON**. The download may contain cookies, query parameters and other sensitive values. Review it before sharing.

The server requires its own host and origin for JSON submissions, rejects non-public DNS results and never follows web-mode redirects. Keep it on loopback. DNS validation is a point-in-time check. Do not expose this local tool as a network service. Use the standalone API for the existing separately deployed frontend.

## Review saved reports

Select **Open report**, choose a JSON export and press **Open**. A file may hold one report or an array of reports, including CLI JSON redirected to a file. Switch between targets using the selector. The saved timestamp appears when available. Optional connection details may be absent in older files. **Save JSON** downloads the selected report.

Select **Compare reports**, choose the baseline on the left and the current file on the right, then press **Compare**. Use the same rules on both sides. Matching uses exact original targets, independent of order. Expand **Target changes** for additions and removals. The score change is current minus baseline. The counts include unchanged findings, while the list shows new and resolved findings only. **Download comparison** exports all targets with the same result as `argus-header diff before.json after.json --json` using the same policy flags. This export is a comparison and cannot be reopened as a scan.

Filter by severity and category or search ID and title without regard to case. Filters combine. **Reset filters** restores the complete list. Downloads and scores always use unfiltered data.

Use UTF-8 JSON, up to 5 MiB per input. Empty batches, failed scans, duplicate targets, malformed data and comparisons without a shared target are rejected. The packaged server receives the selected file contents over loopback and never follows URLs inside reports. No report history is stored. **Clear** or changing modes discards the session. Existing files on disk remain untouched.

## Interpret a connection

```sh
argus-header https://example.com --json report.json
```

The JSON report and API include a top-level `connection` object. The CLI, Markdown and `--report` HTML view show the main fields. The existing report schema version stays at 0.8 because these fields are additive. SARIF continues to carry findings.

| Field | Meaning |
| --- | --- |
| `http_version`, `http2` | Protocol of the response. HTTP/1.1 does not establish whether another client could negotiate HTTP/2. |
| `https` | Whether the final URL uses HTTPS |
| `tls.version`, `tls.cipher`, `tls.alpn` | Negotiated TLS protocol, cipher suite and application protocol |
| `certificate.subject`, `issuer`, `names` | Peer certificate identity, issuing authority and alternative DNS or IP names |
| `certificate.valid_from`, `valid_until` | UTC timestamps |
| `certificate.days_remaining`, `status` | Whole days remaining against the local clock. The reminder appears at 30 days or less. |

Plain HTTP has null TLS and certificate fields. Missing socket information also produces null values. Verification failure stops the request. No unverified retry is made. The tool reports the connection it receives, which may reflect a configured proxy. It does not enumerate other TLS versions or independently check revocation. Connection observations do not change the header score.

## Passive CORS review

The additional rules inspect the current response only. A fixed origin alone cannot establish reflection. No synthetic Origin or OPTIONS request is sent. Disable these rules with `rules: {cors: false}` in the CLI configuration.

| Rule | What to review |
| --- | --- |
| ARGUS-CORS-007 | Invalid credential value. The enabled value is case-sensitive `true`. |
| ARGUS-CORS-008 | A list, path, invalid port or malformed allow-origin value |
| ARGUS-CORS-009 | Wildcard methods or header lists paired with credentials |
| ARGUS-CORS-010 | Attempted exposure of cookie response headers that browsers filter |

See MDN on [allow-origin](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin), [credentials](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Credentials) and [exposed headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Expose-Headers).

## Verify

Run `python -m pytest -q tests/test_connection.py tests/test_cors.py tests/test_web.py` for deterministic checks. Run `python -m pytest -q` for the full suite. The existing requester smoke tests use the network. Validate the specification with `openspec validate browser-transport-review --strict`.


### Browser regression test

With Chrome installed (or set `ARGUS_BROWSER=bundled` for Playwright Chromium), run `npm install --no-save --no-package-lock playwright-core` in a disposable checkout. Start `argus-header --web --port 8765 --no-browser` and run `node tests/browser_review.cjs http://127.0.0.1:8765/` in another terminal. The test uses synthetic files and checks target selection, filtering, exports, clearing and viewport widths. These development dependencies are optional.

## Comparison review

Choose **Compare reports**, select two saved JSON files, then select **Compare**. The overview follows baseline order. Use the target buttons or the target selector to inspect findings. Added and removed targets appear separately under **Target changes**. Filters affect the detail list only.

Open the context groups to see recorded request methods, Argus versions and rule settings. A missing field is unknown, including when an older report omitted its configuration. A change can explain a score difference but never changes the recorded scores or the gate decision.

For a local CI preview, choose a severity, an allowed drop in points, or both. Select **Compare** again. A drop equal to the limit passes that check. A new finding at or above the chosen severity fails the target. Both files must cover identical targets when limits apply. Review individual failures in the target details. **Clear limits** restores an informational comparison.

**Copy command** uses placeholder paths. Replace them with your own file paths in the terminal. **Download comparison** saves all targets, their context and violations, and the chosen policy as JSON. With no limits, the policy is null. The browser sends the two files only to the local Argus process.
