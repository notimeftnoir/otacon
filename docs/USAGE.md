# Usage

_[← back to the README](../README.md)_ · [Usage](USAGE.md) · [Scoring](SCORING.md) · [Output](OUTPUT.md) · [CI/CD](CI.md) · [FAQ](FAQ.md) · [Design](DESIGN.md)

---

```bash
otacon                                        # interactive mode (guided prompts)
otacon scan example.com                       # one-shot scan, all signals
otacon scan example.com --no-http             # DNS only — faster, fewer signals
otacon scan example.com --all                 # include unregistered variants
otacon scan example.com --concurrency 100     # crank concurrency (default 50)
otacon scan example.com --exclude "alias.com,brand.io"
otacon scan example.com --exclude-file allowed.txt
otacon scan example.com --json r.json --html r.html --markdown r.md --csv r.csv --sarif r.sarif
otacon scan example.com --nameserver 1.1.1.1,9.9.9.9
otacon scan example.com --proxy http://127.0.0.1:8080
otacon scan --config otacon.toml
otacon scan example.com --fail-on high        # CI gate — exit 2 on high/critical
otacon scan example.com --weights-file weights.json  # custom scoring weights
otacon watch example.com --db history.db --webhook https://hooks.slack.com/services/...

# Scan multiple domains (sequential)
otacon scan github.com google.com example.com

# Scan from a file (one domain per line, # = comment)
otacon scan --domains-file brands.txt

# Combine: extra domains alongside a file
otacon scan mycompany.com --domains-file more_brands.txt

# Aggregated HTML report for all domains
otacon scan github.com google.com --html report.html

# Aggregated JSON export
otacon scan --domains-file brands.txt --json results.json

# Fail CI if any domain has a critical hit
otacon scan --domains-file brands.txt --fail-on critical

otacon generate example.com -o variants.txt   # wordlist only, no network
otacon --debug scan example.com               # global flags precede the subcommand
otacon --version                              # print version and exit
```

### CLI flags reference

> **Placement matters:** `--debug`/`--quiet`/`--version` belong to `otacon` itself and must come
> **before** the subcommand (`otacon --debug scan example.com`). Every other flag below belongs to
> `scan` and comes **after** it (`otacon scan example.com --fail-on high`).

**Global options** (before the subcommand):

| Flag | Default | Description |
|---|---|---|
| `--debug`, `-v`, `--verbose` | off | Log DNS/WHOIS/HTTP graceful-degradation events to stderr. |
| `--quiet`, `-q` | off | Disable UI/banner/progress; print JSON to stdout. |
| `-V`, `--version` | — | Print version and exit. |

The two combine: `otacon -q -v scan example.com > report.json 2> debug.log` keeps
the JSON on stdout clean and puts every degradation event in `debug.log`.

**`scan` options** (after `otacon scan`):

| Flag | Default | Description |
|---|---|---|
| `--no-http` | off | Skip HTTP & TLS probing. DNS+MX+WHOIS only. Disables the `»` defensive flag. |
| `--no-whois` | off | Skip RDAP / WHOIS registration-age lookups. |
| `--no-dnsbl` | off | Skip passive Spamhaus DBL / SURBL reputation lookups. |
| `--no-ct` | off | Skip Certificate Transparency discovery (`crt.sh` / Certspotter). |
| `--no-asn` | off | Skip passive IP-to-ASN enrichment (Team Cymru DNS). |
| `--nameserver`, `--dns` | system | Comma-separated IPv4/IPv6 DNS resolvers (e.g. `1.1.1.1,9.9.9.9`). |
| `--proxy` | — | HTTP/HTTPS proxy URL for HTTP, RDAP, and CT requests (e.g. `http://127.0.0.1:8080`). |
| `--all` | off | Show unregistered variants in the output. |
| `-c`, `--concurrency` | `50` | Max concurrent DNS/HTTP checks. Raise carefully — your resolver may rate-limit. |
| `-x`, `--exclude` | — | Comma-separated whitelist: `--exclude "alias.com,brand.io"` |
| `--exclude-file` | — | Path to a file with one domain per line. `#` starts a comment. |
| `--domains-file`, `-D` | — | File with one domain per line (`#` = comment) — scan many targets in one run. |
| `--json` | — | Write the full report (every variant, every signal, every reason) to a file. |
| `--markdown` / `--md` | — | Write a Markdown table ready to paste into a ticket. |
| `--html` | — | Write a self-contained dark-theme HTML report. |
| `--csv` | — | Write a CSV report of registered domains (spreadsheet-safe, CWE-1236 hardened). |
| `--sarif` | — | Write a SARIF 2.1.0 report for GitHub Code Scanning and SIEM ingestion. |
| `--fail-on` | — | `low` / `medium` / `high` / `critical` — exit `2` when any registered variant reaches this level. |
| `-w`, `--weights-file` | — | Path to a JSON file overriding default scoring weights (see below). |
| `-C`, `--config` | `./otacon.toml` | Path to a TOML project config file (auto-loaded from CWD if present). |

<details>
<summary><b>Custom scoring weights (<code>--weights-file</code>)</b></summary>

Override any subset of the default point values without touching `scoring/config.py`. Unspecified keys keep their default:

```json
{
  "points_mx": 30,
  "points_ssl_fresh": 15,
  "kind_base": { "homoglyph": 30 }
}
```

```bash
otacon scan example.com --weights-file weights.json
```

</details>

<details>
<summary><b>Project configuration (<code>otacon.toml</code>)</b></summary>

Place an `otacon.toml` in your working directory (or pass `--config path/to/otacon.toml`). CLI flags always override values from the file:

```toml
domains = ["example.com"]
exclude = ["example-alias.com"]
nameservers = ["1.1.1.1", "9.9.9.9"]
keywords = ["sso", "okta", "intranet"]
tlds = ["bank", "finance"]
concurrency = 40
# proxy = "http://127.0.0.1:8080"

[checks]
http = true
whois = true
dnsbl = true
ct = true
asn = true

[ci]
fail_on = "high"

[notify]
db = "otacon-history.db"
webhook = "https://hooks.slack.com/services/T000/B000/XXXX"
format = "auto" # auto | json | slack | discord | teams

[scoring]
points_mx = 30
```

</details>

**`generate` options** (after `otacon generate`):

| Flag | Default | Description |
|---|---|---|
| `-n`, `--limit` | `0` (all) | Print only the first N variants. The file written by `--output` always contains every variant. |
| `-o`, `--output` | — | Write the variants, one per line, to a file — a wordlist for `subfinder`, `nuclei`, `ffuf`, etc. |
| `-x`, `--exclude` | — | Comma-separated whitelist, same syntax as `scan`. |
| `--exclude-file` | — | Path to a whitelist file, one domain per line. |
| `-C`, `--config` | `./otacon.toml` | Load custom `keywords`, `tlds`, and `exclude` entries from `otacon.toml`. |

**`watch` options** (after `otacon watch`):

| Flag | Default | Description |
|---|---|---|
| `--db` | `otacon-history.db` | SQLite database storing previous scan snapshots per domain. |
| `--webhook` | — | Webhook URL (Slack, Discord, Teams, or generic JSON) notified only on changes. |
| `--webhook-format` | `auto` | Payload format: `auto`, `json`, `slack`, `discord`, or `teams`. |
| `--min-risk` | `low` | Minimum risk level required to trigger webhook alerts and `--fail-on-threats`. |
| `--alert-on-baseline` | off | Alert even on the very first baseline scan for a target. |
| `--interval` | `0` | Seconds between watch cycles (`0` = single run for cron/CI). |
| `--fail-on-threats` | off | Exit `2` on alertable changes, or `3` if a scan was degraded. |

### Exit codes (for CI gating)

| Code | Meaning |
|---|---|
| `0` | Clean — nothing at/above the `--fail-on` threshold |
| `1` | Runtime error (bad input, empty domain, file I/O error) |
| `2` | Threshold breached — at least one registered variant met `--fail-on` |
| `3` | Nothing breached, but the result is unverified — DNS or probe failures reached the degraded threshold, DNSBL or CT results were incomplete, a reputation list refused the query, or a domain could not be scanned. Only with `--fail-on`. |

---

---

## Modes

Otacon has four subcommands plus an interactive guided mode:

| Mode | Network? | Use when |
|---|---|---|
| `scan` | yes | One-shot audit. Most common. |
| `watch` | yes | Stateful monitoring backed by SQLite history with diffing and Slack/Discord/Teams/JSON webhook alerts. |
| `generate` | **no** | Offline wordlist generation. Useful for feeding into external tooling (`subfinder`, `nuclei`, etc.) or sanity-checking what Otacon *would* check. |
| `diff` | **no** | Compare two saved JSON reports to see what changed between scans. |
| *(no subcommand)* | yes | **Interactive mode** — guided prompts, then a post-scan action loop (open in browser, WHOIS, rescan, allow-list). |

---

---

## Interactive mode

Run `otacon` with no subcommand for a guided experience. After the scan, you can act on each registered domain individually:

```text
Action for githubupdate.com:
  [*] [o]pen      — preview URL & sandbox link, prompt before opening
      [w]hois     — show registration info (via RDAP / WHOIS)
      [t]akedown  — generate abuse / phishing takedown notice
      [e]xport    — save result as JSON
      [a]llow     — skip in this session
      [r]escan    — re-check this domain now
      [b]ack      — pick a different domain
      [q]uit      — exit actions
```

Designed for triaging a fresh scan without leaving the terminal: safely inspect lookalike sites via urlscan sandbox links, retrieve RDAP/WHOIS details, draft abuse takedown notices with embedded technical evidence, or allow-list defensive domains.

Picking a domain first shows its **dossier**: every signal Otacon found, each with a one-line explanation of what it means (for example *Mail: mx.lookalike.com, can send email that looks like it is from you*).

---

## Terminal output

Every scan ends with a **verdict card**: a plain-language headline, a bar showing how the registered lookalikes split across risk levels, and the raw counts. Below it, each row of the table lists the domain's two strongest reasons. A short *Next steps* list suggests the follow-up commands that fit the result; `-q` silences it along with the rest of the UI.

The bare `otacon` command opens with a short animation: the wordmark decodes out of lookalike characters. It only plays in an interactive colour terminal. Pipes, CI (`CI` set), `NO_COLOR` and `OTACON_NO_ANIMATION=1` get the static banner instead.

---

## Whitelist / defensive flag

Brands often own their own lookalikes defensively (e.g., `google.com` owns `gooogle.com` and redirects it). Otacon flags these with `»` when the redirect points back to the original:

```text
microsft.com    » microsoft.com    crit(85) — but defensive
```

After the scan, Otacon offers to write all `»`-flagged domains to `whitelist.txt`. Future runs in the same directory pick this file up automatically; you can also point at a custom file with `--exclude-file path/to/list.txt`.

Whitelist file format:

```text
# defensive registrations, owned by us
gooogle.com
goggle.com
g00gle.com
```

Whitelisted domains are skipped before any network call — saving both time and quota.

---

---

## Reading a report

The [technique table in the README](../README.md#detection-techniques) lists
real generator output, not illustrations. Two details worth knowing before
you read a report:

- **Unicode look-alikes are emitted as punycode.** Swapping the `l` in
  `example.com` for a Polish `ł` is reported as `xn--exampe-7db.com`, because
  that is the name DNS actually resolves and the form you will see in logs.
  Those land under **IDN**, which leaves the **Homoglyph** rows for the ASCII
  confusables (`1`/`l`, `4`/`a`, `rn`/`m`).
- **Each variant is reported once, under the first technique that produced it.**
  Techniques overlap, and the priority order is the one in that table. That is
  why `examples.com` is labelled a typo rather than a plural for a target like
  `example.com`: `s` sits next to `e` on QWERTY, so the typo generator reaches
  it first. On `shop.com`, where no adjacent key produces it, `shops.com`
  comes through as a plural.

The generator deduplicates results and **never includes the original domain** in the output.
