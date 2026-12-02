# Security Policy

This repository runs an automated security gate (`.github/workflows/security-gate.yaml`).
Semgrep, Grype and Gitleaks scan every pull request, and a failing scan blocks the merge.
Semgrep and Grype findings are tracked as alerts under **Security → Code scanning**.

## Fix deadlines

Every Code scanning alert must be fixed or triaged within the deadline for its severity,
counted from the day the alert opens.

| Severity | Fix within |
|---|---|
| Critical | 7 days |
| High | 30 days |
| Medium | 90 days |
| Low | 180 days |

Severity comes from the tool. Grype reports Critical/High/Medium/Low directly.
Semgrep reports Error/Warning/Note, which count as High, Medium and Low.

The **Defect Metrics** workflow (`.github/workflows/defect-metrics.yaml`) checks these
deadlines every Monday. It fails when an open alert is past its deadline, and it reports
time to fix and the false-positive rate.

## Triage

Every alert ends in one of two ways:

- **Fixed:** the code or dependency is changed, and the alert closes on the next scan.
- **Dismissed with a reason:** in the alert, choose *Dismiss* and pick
  *False positive*, *Used in tests* or *Won't fix*, with a comment explaining why.
  *Won't fix* needs a note on the accepted risk.

Dismissals marked *False positive* feed the false-positive rate. A rule that produces
mostly false positives should be tuned or removed from the Semgrep configuration.

## Secrets

- Real credentials are never committed. They are stored as GitHub encrypted secrets.
- GitHub secret scanning and push protection are enabled for this repository.
- A leaked credential is rotated immediately. Removing it from the code is not enough,
  because it stays in the git history.
- Juice Shop's planted credentials are deliberate test data for the training app.

## Reporting a vulnerability

Report suspected vulnerabilities privately through **Security → Report a vulnerability**
(GitHub private vulnerability reporting), not in a public issue.
