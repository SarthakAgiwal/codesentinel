<div align="center">

# CodeSentinel

### Free, offline source code security scanner — SAST, SCA, secrets and IaC in one report

Finds vulnerabilities in **PHP, C#/ASP.NET, Java, Python and JavaScript/Node.js** code, explains each one in plain
language with **the exact line to change**, and keeps false positives out of the report.
Runs on **Windows and Linux** with no cloud and no account — your source code never leaves your machine.

[![Release](https://img.shields.io/github/v/release/SarthakAgiwal/codesentinel?label=release)](https://github.com/SarthakAgiwal/codesentinel/releases/latest)
[![OWASP Benchmark Java](https://img.shields.io/badge/OWASP%20Benchmark%20Java-88%25%20found-brightgreen)](#how-good-is-it-measure-it-yourself)
![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-blue)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Offline](https://img.shields.io/badge/runs-100%25%20offline-orange)
[![Stars](https://img.shields.io/github/stars/SarthakAgiwal/codesentinel?style=social)](https://github.com/SarthakAgiwal/codesentinel/stargazers)

[Website](https://sarthakagiwal.github.io/codesentinel/) ·
[Download](https://github.com/SarthakAgiwal/codesentinel/releases/latest) ·
[Benchmarks](#how-good-is-it-measure-it-yourself) ·
[Report a false positive](https://github.com/SarthakAgiwal/codesentinel/issues/new/choose)

<img src="docs/images/report-fix-first.png" width="420" alt="CodeSentinel PDF report: real issues first, false positives in the appendix">
<img src="docs/images/issue-with-fix.png" width="420" alt="CodeSentinel issue page with the exact fix for each location">

</div>

> **Public edition.** This repository contains the full scanning, filtering, fix and reporting engine.
> The **AI engine** — the offline-trained false-positive model, the local-LLM vulnerability finder and AI-written
> fixes — is **not included** and is still in private development. Everything else works without it.

## Why CodeSentinel

- **One scan, one report.** Code (SAST), hard-coded secrets, vulnerable libraries (SCA), Dockerfile / Terraform /
  web.config settings and a threat model - instead of five tools and five reports.
- **Real issues first.** Every issue is marked Confirmed, Likely real or Needs review. False positives go to an
  appendix with the reason they were removed - nothing disappears silently.
- **The fix, not just the finding.** The exact file and line, a plain-language explanation and a diff of the change.
- **Measured, not claimed.** Ships with a labelled test project and a `bench` command that scores it against OWASP
  Benchmark and Juice Shop answer keys - see the [results](#how-good-is-it-measure-it-yourself).
- **Private by design.** Offline scanners, zip-only uploads checked for malware, secrets masked everywhere.

Built by Sarthak Agiwal, VAPT consultant, to make source-code reviews faster and the reports more useful to developers.
If CodeSentinel helps you, a ⭐ helps other people find it.

## What it does

| Area | How |
|---|---|
| **Code (SAST)** | Semgrep (offline rule pack + CodeSentinel's own rules for PHP, C#/ASP.NET, JavaScript and inline scripts), Bandit, Flawfinder, mobsfscan |
| **Secrets** | Gitleaks (files and git history) and Trivy; every secret is masked in the app and in reports |
| **Dependencies (SCA)** | Trivy, Grype, OSV-Scanner, plus CISA KEV and EPSS to show which CVEs are being exploited |
| **Infrastructure & config** | Trivy misconfiguration checks, Semgrep IaC rules, ASP.NET web.config checks |
| **Whole-app checks** | Missing HSTS / clickjacking headers, third-party JavaScript libraries copied into the source and their known CVEs (jQuery, Bootstrap, Moment, Lodash…) |
| **Threat model** | Built from the code (entry points, data stores, third parties), STRIDE threats linked to findings, editable diagram |
| **False-positive reduction** | Documented rules: test and copied third-party code, placeholder secrets, dev-only dependencies, lock-file-pinned versions, escaped input, parameterised SQL, randomness or hashing not used for security — every removed result is listed with its reason |
| **Personal fixes** | For dependencies, secrets, TLS settings, cookies, target=_blank, web storage, security headers: the exact file and line, and a diff of the change |
| **Triage** | Checkmarx-style states (To Verify, Confirmed, Urgent, Not Exploitable, Proposed Not Exploitable, Accepted Risk) with notes and history |
| **Reports** | PDF with contents page, executive summary, issues grouped with every location, likely-real issues first, false positives in an appendix; also Word and Excel |

Safety built in: only **.zip** uploads are accepted. Each zip is checked for malware (Microsoft Defender or ClamAV),
path tricks and zip bombs. A zip with no source code in it is refused. Scanners run offline, and updates to rules
and the app are applied only after you approve them.

## Install (quick start)

Requires Python 3.11+.

```powershell
git clone https://github.com/SarthakAgiwal/codesentinel.git
cd codesentinel
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # Linux: source .venv/bin/activate
python -m pip install -e .
python selftest.py                    # ends with ALL PASSED
python -m codesentinel shortcut       # desktop + Start-menu shortcut
python -m codesentinel.gui            # open the app
```

Install the scanners you want (the **System** page shows what is missing):
`python -m pip install semgrep bandit flawfinder mobsfscan`, and the Gitleaks, Trivy, Grype and OSV-Scanner
binaries from their GitHub releases.

## Use

1. Sign in (the first start creates the administrator account).
2. **New scan** → pick the source **.zip** → check the inventory (files, languages, lines of code, hashes) →
   choose the scan type (Full review, Code only, Secrets only, Dependencies only, Infrastructure) → Start.
3. **Findings** → triage each finding, open the **Fix** tab, click **Write fixes**.
4. **Threat model** → review and edit the generated diagram and threats.
5. **Report** → PDF / Word / Excel.

Command line: `python -m codesentinel --help` (scan, report, db update, news update, users…).

## How good is it? Measure it yourself 

CodeSentinel ships with **CodeSentinel-Bench**, a small shop app in PHP, C#, Java, Python and Node.js with
75 known vulnerabilities and 20 safe look-alikes (each labelled with its CWE). Scan it and score the scan:

    python -m codesentinel.cli scan codesentinel/bench_data/CodeSentinel-Bench.zip -y -o scans/bench
    python -m codesentinel.cli bench scans/bench

The scorecard lists every vulnerability as FOUND, HIDDEN (seen, but set aside as a false positive - the
worst kind of miss) or MISSED, and every safe look-alike as QUIET or FALSE ALARM. It also writes
scorecard.csv for Excel. The same command scores public test projects with their own answer keys:

    git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava
    python -m codesentinel.cli bench-prepare BenchmarkJava -o bench    # also: BenchmarkPython, juice-shop, IssueBlot.NET
    python -m codesentinel.cli scan bench/BenchmarkJava.zip -y -o scans/bjava
    python -m codesentinel.cli bench scans/bjava --answers bench/BenchmarkJava-answers.json

Results with v0.16 (code findings; dependency CVEs need Trivy/OSV databases):

| Test project | Real vulnerabilities found | Hidden by mistake | Safe look-alikes reported |
|---|---|---|---|
| CodeSentinel-Bench (code lines) | 69 of 69 | 0 | 0 of 20 |
| OWASP Benchmark Java 1.2 | 1,248 of 1,415 (88%) | 0 | 552 of 1,325 |
| OWASP Benchmark Python 0.1 | 261 of 452 (58%) | 0 | 117 of 778 |
| IssueBlot.NET, C# / ASP.NET (marked lines, v0.17) | 212 of 389 (54%) | 1 | - |
| OWASP Juice Shop (marked lines) | 7 of 35 (20%) | 0 | - |

Juice Shop is mostly business-logic flaws (weak security questions, allow-lists, access rules) that no
pattern scanner can see. Found something CodeSentinel missed? Open a "Missed vulnerability" issue.

## Tell me what it got wrong

This is how CodeSentinel improves. Use the forms under **Issues → New issue**:

- **False positive** - it reported something that is not a real problem
- **Missed vulnerability** - a real issue it did not report (for example one another scanner found)
- **Bug or crash** - it would not install, scan or make a report

Results, comparisons with other scanners and ideas go in **Discussions**. Please never post confidential code,
secrets or client names - a small example you wrote yourself, or a link to public open-source code, is enough.

## Never commit scan results

Scan folders (`scans/`, `out/`) hold the client's code and the raw scanner output, which contains unmasked secrets.
They are in `.gitignore`. Keep client code and reports off public repositories.

## Status

Early release, tested against commercial SAST results on real PHP, React/FastAPI and ASP.NET Core applications.
Issues and suggestions are welcome.

© Sarthak Agiwal. All rights reserved unless a licence file says otherwise.
