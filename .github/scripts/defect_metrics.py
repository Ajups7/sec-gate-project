#!/usr/bin/env python3
"""Defect-management metrics for GitHub Code scanning alerts.

Reads every Code scanning alert in the repository and reports:
  * open alerts by severity and by tool
  * open alerts past the fix deadline (SLA) set in SECURITY.md
  * mean time to remediate (fixed alerts), by severity
  * false-positive rate (alerts dismissed as "false positive")

Writes a Markdown summary to the GitHub job summary and a metrics.json file.
With ENFORCE_SLA=true, the script exits 1 when any open alert is past its deadline.

Environment:
  GITHUB_TOKEN        token with security-events: read
  GITHUB_REPOSITORY   owner/repo (set automatically in GitHub Actions)
  ENFORCE_SLA         "true" to fail on deadline breaches (default "false")
  ALERTS_FILE         optional: read alerts from a JSON file instead of the API (for testing)
"""
import json
import os
import sys
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone

# Fix deadlines in days, by severity. Keep in step with SECURITY.md.
SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180}
SEVERITY_ORDER = ["critical", "high", "medium", "low"]

# Tools that don't report a security severity (Semgrep) report error/warning/note.
FALLBACK_SEVERITY = {"error": "high", "warning": "medium", "note": "low"}


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def severity_of(alert):
    rule = alert.get("rule") or {}
    level = (rule.get("security_severity_level") or "").lower()
    if level in SLA_DAYS:
        return level
    return FALLBACK_SEVERITY.get((rule.get("severity") or "").lower(), "low")


def fetch_alerts(repo, token):
    """Return all Code scanning alerts (every state), following pagination."""
    alerts, url = [], f"https://api.github.com/repos/{repo}/code-scanning/alerts?per_page=100"
    while url:
        request = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        })
        try:
            with urllib.request.urlopen(request) as response:
                alerts.extend(json.load(response))
                url = next_link(response.headers.get("Link", ""))
        except urllib.error.HTTPError as err:
            if err.code in (403, 404):
                print(f"::warning::Code scanning alerts unavailable (HTTP {err.code}). "
                      "Check that Code scanning has results and the token has security-events: read.")
                return []
            raise
    return alerts


def next_link(link_header):
    for part in link_header.split(","):
        if 'rel="next"' in part:
            return part[part.find("<") + 1:part.find(">")]
    return None


def compute(alerts, now):
    open_alerts = [a for a in alerts if a.get("state") == "open"]
    fixed = [a for a in alerts if a.get("state") == "fixed"]
    dismissed = [a for a in alerts if a.get("state") == "dismissed"]

    breaches = []
    for alert in open_alerts:
        sev = severity_of(alert)
        age = (now - parse_time(alert["created_at"])).days
        if age > SLA_DAYS[sev]:
            breaches.append({
                "number": alert.get("number"),
                "severity": sev,
                "age_days": age,
                "sla_days": SLA_DAYS[sev],
                "rule": (alert.get("rule") or {}).get("id", ""),
                "tool": (alert.get("tool") or {}).get("name", ""),
                "url": alert.get("html_url", ""),
            })

    fix_days = defaultdict(list)
    for alert in fixed:
        created, closed = parse_time(alert.get("created_at")), parse_time(alert.get("fixed_at"))
        if created and closed:
            fix_days[severity_of(alert)].append((closed - created).total_seconds() / 86400)

    reasons = Counter((a.get("dismissed_reason") or "unknown") for a in dismissed)
    triaged = len(fixed) + len(dismissed)
    false_positives = reasons.get("false positive", 0)

    return {
        "generated_at": now.isoformat(timespec="seconds"),
        "totals": {"all": len(alerts), "open": len(open_alerts), "fixed": len(fixed), "dismissed": len(dismissed)},
        "open_by_severity": {s: sum(1 for a in open_alerts if severity_of(a) == s) for s in SEVERITY_ORDER},
        "open_by_tool": dict(Counter((a.get("tool") or {}).get("name", "unknown") for a in open_alerts)),
        "sla_days": SLA_DAYS,
        "sla_breaches": sorted(breaches, key=lambda b: (SEVERITY_ORDER.index(b["severity"]), -b["age_days"])),
        "mean_days_to_fix": {s: round(sum(v) / len(v), 1) for s, v in fix_days.items() if v},
        "dismissed_by_reason": dict(reasons),
        "false_positive_rate": round(false_positives / triaged, 3) if triaged else None,
    }


def to_markdown(m):
    lines = ["## Defect management metrics", "",
             f"Generated {m['generated_at']}", "",
             "| Severity | Open | Fix deadline | Past deadline | Mean days to fix |",
             "|---|---|---|---|---|"]
    breach_count = Counter(b["severity"] for b in m["sla_breaches"])
    for s in SEVERITY_ORDER:
        mttr = m["mean_days_to_fix"].get(s, "—")
        lines.append(f"| {s.title()} | {m['open_by_severity'][s]} | {m['sla_days'][s]} days | {breach_count.get(s, 0)} | {mttr} |")
    t = m["totals"]
    fp = "—" if m["false_positive_rate"] is None else f"{m['false_positive_rate']:.0%}"
    lines += ["",
              f"**Alerts:** {t['all']} total · {t['open']} open · {t['fixed']} fixed · {t['dismissed']} dismissed",
              "",
              "**Open by tool:** " + (", ".join(f"{k} {v}" for k, v in sorted(m["open_by_tool"].items())) or "none"),
              "",
              f"**False-positive rate:** {fp} of triaged alerts",
              ""]
    if m["sla_breaches"]:
        lines += ["### Past the fix deadline", "", "| Alert | Severity | Age (days) | Deadline | Rule |", "|---|---|---|---|---|"]
        for b in m["sla_breaches"][:50]:
            lines.append(f"| [#{b['number']}]({b['url']}) | {b['severity'].title()} | {b['age_days']} | {b['sla_days']} | `{b['rule']}` |")
        if len(m["sla_breaches"]) > 50:
            lines.append(f"| … | | | | {len(m['sla_breaches']) - 50} more in metrics.json |")
    return "\n".join(lines) + "\n"


def main():
    if os.environ.get("ALERTS_FILE"):
        with open(os.environ["ALERTS_FILE"]) as f:
            alerts = json.load(f)
    else:
        alerts = fetch_alerts(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_TOKEN"])

    metrics = compute(alerts, datetime.now(timezone.utc))
    with open("metrics.json", "w") as f:
        json.dump(metrics, f, indent=2)

    summary = to_markdown(metrics)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(summary)
    print(summary)

    breaches = len(metrics["sla_breaches"])
    if breaches and os.environ.get("ENFORCE_SLA", "false").lower() == "true":
        print(f"::error::{breaches} open alert(s) are past their fix deadline (see SECURITY.md).")
        sys.exit(1)


if __name__ == "__main__":
    main()
