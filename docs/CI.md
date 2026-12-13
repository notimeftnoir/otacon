# CI/CD integration

_[← back to the README](../README.md)_ · [Usage](USAGE.md) · [Scoring](SCORING.md) · [Output](OUTPUT.md) · [CI/CD](CI.md) · [FAQ](FAQ.md) · [Design](DESIGN.md)

---

Add a brand-protection gate to your release pipeline. If a critical impersonation goes live, the pipeline fails.

### GitHub Actions (with SARIF upload to Security tab)

```yaml
name: brand-protection
on:
  schedule:
    - cron: "0 6 * * *"   # daily at 06:00 UTC
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install otacon
      - run: otacon scan example.com --json report.json --sarif otacon.sarif --fail-on critical
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: otacon.sarif
      - if: failure()
        uses: actions/upload-artifact@v4
        with:
          name: otacon-report
          path: report.json
```

### Continuous SOC Monitoring (cron + SQLite + Slack/Discord webhook)

```bash
# Run once per hour from cron or a CI runner with cached history DB:
otacon watch --config otacon.toml --db /var/lib/otacon/history.db \
  --webhook "$SLACK_WEBHOOK_URL" --min-risk medium --fail-on-threats
```

### GitLab CI

```yaml
brand-protection:
  image: python:3.12
  before_script:
    - pip install otacon
  script:
    - otacon scan $CI_PROJECT_NAME.com --html report.html --fail-on high
  artifacts:
    when: always
    paths: [report.html]
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
```

---
