"""Score a scan against an answer key - how many real vulnerabilities did CodeSentinel find, miss or hide?

Answer keys this understands:
  * CodeSentinel-Bench answers.json - our own labelled test project (every vulnerable line and its
    safe twin, in PHP, C#, Java, Python, JavaScript, config, IaC, secrets and dependencies)
  * OWASP Benchmark expectedresults-*.csv (Java 1.2 and Python 0.1) - one CWE per test file, real or not
  * OWASP Juice Shop - the "vuln-code-snippet vuln-line" markers its authors put on the vulnerable lines

Result for every labelled vulnerability: FOUND (open in the report), HIDDEN (a scanner saw it but a
false-positive filter or the AI set it aside - the worst kind of miss), or MISSED (no scanner saw it).
For every safe twin: QUIET (good) or FALSE ALARM (reported although safe).
"""
from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

# Weaknesses that are the same problem under different CWE numbers. Any overlap = match.
FAMILIES: list[set[str]] = [
    {"89", "564", "943", "90"},                         # SQL / NoSQL / LDAP injection
    {"113", "93", "644"},                               # header / cookie injection (response splitting)
    {"78", "77", "88"},                                 # OS command injection
    {"79", "80", "83", "116"},                          # XSS
    {"22", "23", "36", "73", "98", "829", "434"},       # path traversal / file inclusion
    {"502"},                                            # unsafe deserialization
    {"601"},                                            # open redirect
    {"327", "328", "916", "759", "760", "326"},         # weak hash / crypto
    {"330", "338", "331"},                              # weak randomness
    {"918"},                                            # SSRF
    {"94", "95", "96", "1336"},                         # code / template injection
    {"798", "259", "321", "522", "312", "547"},         # hard-coded secrets
    {"611", "776", "827"},                              # XXE
    {"1004", "614", "315", "1275"},                     # cookie flags
    {"209", "200", "497", "215", "548", "538", "532"}, # information exposure
    {"489", "215", "11"},                               # debug mode
    {"1321", "915"},                                    # prototype pollution / mass assignment
    {"347", "287", "345", "757"},                       # JWT / signature checks
    {"922", "312", "359"},                              # sensitive data in browser storage
    {"1395", "1104", "937", "1035"},                    # vulnerable / unmaintained components
    {"295", "297", "599"},                              # certificate validation
    {"99", "15", "641"},                                # resource / connection-string injection
    {"404", "772"},                                     # resources not released
    {"256", "260", "258", "522"},                       # passwords stored badly
]
NEAR = 2                    # a finding up to 2 lines away from the labelled line still counts
INFRA = {"284", "250", "269", "732", "668", "1104"}     # config / IaC labels: any finding on that line counts
LABEL_RE = re.compile(r"(?:#|//|<!--)\s*@(VULN|SAFE)(-NEXT)?\s+CWE-(\d+)\s*(?:-->)?")


def _cwes(text: str) -> set[str]:
    return set(re.findall(r"CWE-?(\d+)", text or "", re.I))


# Rule names that show which weakness a rule is about, whatever CWE number it carries
# (Semgrep calls PHP readfile($user) "tainted-filename" with CWE-918, eval() in PHP CWE-78, ...).
KEYWORDS: dict[str, tuple[str, ...]] = {
    "22": ("path-traversal", "traversal", "tainted-filename", "file-inclusion", "path-from"),
    "95": ("eval", "code-injection", "template-string", "ssti", "exec-detected"),
    "347": ("jwt",), "502": ("deserializ", "pickle", "unserialize", "yaml-load", "marshal"),
    "601": ("redirect",), "918": ("ssrf",), "79": ("xss", "innerhtml", "insecure-document-method", "raw-html"),
    "89": ("sql",), "78": ("command-injection", "os-command", "subprocess", "child-process", "shell"),
    "798": ("hardcoded", "hard-coded", "secret", "credential", "password"),
}


def _family(cwe: str) -> set[str]:
    for fam in FAMILIES:
        if cwe in fam:
            return fam
    return {cwe}


def same_weakness(a: set[str], b: set[str]) -> bool:
    if a & b:
        return True
    return any(a & fam and b & fam for fam in FAMILIES)


def _keyword_match(cwe: str, rule_id: str) -> bool:
    rid = (rule_id or "").lower()
    return any(k in rid for c in _family(cwe) for k in KEYWORDS.get(c, ()))


@dataclass
class Label:
    file: str                   # path relative to the project root, with "/"
    line: int                   # 0 = whole file (dependencies)
    cwe: str                    # "89"
    real: bool                  # True = vulnerable, False = safe twin / known false positive
    note: str = ""              # e.g. the package name for a dependency
    result: str = ""            # FOUND | HIDDEN | MISSED | QUIET | FALSE ALARM
    by: list = field(default_factory=list)   # rules that matched


# ----------------------------------------------------------------------------- answer keys
def build_bench(src: Path, dst: Path, deps: list[dict] | None = None) -> list[Label]:
    """Copy a labelled source tree to dst with the @VULN/@SAFE markers removed; return the answer key.
    The markers must never reach the scanner or the AI - they would give the answer away."""
    labels: list[Label] = []
    for p in sorted(src.rglob("*")):
        if not p.is_file() or (p.parent == src and (p.name in ("bench-deps.json",) or p.name.startswith("README"))):
            continue
        rel = p.relative_to(src).as_posix()
        out = dst / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            out.write_bytes(p.read_bytes())
            continue
        kept: list[str] = []
        pending: list[tuple[str, str]] = []
        for raw in text.splitlines():
            m = LABEL_RE.search(raw)
            if m and m.group(2):                            # "@VULN-NEXT": a label line of its own
                pending.append((m.group(1), m.group(3)))
                continue
            line = LABEL_RE.sub("", raw).rstrip() if m else raw
            kept.append(line)
            n = len(kept)
            for kind, cwe in pending:
                labels.append(Label(rel, n, cwe, kind == "VULN"))
            pending = []
            if m:
                labels.append(Label(rel, n, m.group(3), m.group(1) == "VULN"))
        out.write_text("\n".join(kept) + "\n", encoding="utf-8")
    for d in deps or []:
        labels.append(Label(d["file"], 0, d.get("cwe", "1395"), True, note=d["package"]))
    return labels


def save_answers(labels: list[Label], path: Path, name: str = "CodeSentinel-Bench") -> None:
    path.write_text(json.dumps({"name": name, "labels": [
        {"file": l.file, "line": l.line, "cwe": l.cwe, "real": l.real, "note": l.note} for l in labels]},
        indent=1), encoding="utf-8")


def load_answers(path: Path, repo: Path | None = None) -> tuple[str, list[Label]]:
    """answers.json, an OWASP Benchmark expectedresults-*.csv, or a Juice Shop source folder."""
    path = Path(path)
    if path.is_dir() and (path / "data" / "static" / "codefixes").is_dir():
        return "OWASP Juice Shop", juice_shop_labels(path)
    if path.suffix.lower() == ".csv":
        return f"OWASP Benchmark ({path.name})", owasp_benchmark_labels(path, repo)
    data = json.loads(path.read_text(encoding="utf-8"))
    return data.get("name", path.stem), [Label(d["file"], int(d["line"]), str(d["cwe"]), bool(d["real"]),
                                               d.get("note", "")) for d in data["labels"]]


def owasp_benchmark_labels(csv_path: Path, repo: Path | None = None) -> list[Label]:
    """'# test name, category, real vulnerability, cwe' -> one whole-file label per test case."""
    root = Path(repo) if repo else csv_path.parent
    files = {}
    for p in root.rglob("BenchmarkTest*.*"):
        if p.suffix in (".java", ".py"):
            files[p.stem] = p.relative_to(root).as_posix()
    labels = []
    with csv_path.open(encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#") or len(row) < 4:
                continue
            test, real, cwe = row[0].strip(), row[2].strip().lower() == "true", row[3].strip()
            if test in files:
                labels.append(Label(files[test], 0, cwe, real, note=row[1].strip()))
    return labels


JUICE_CWE = {   # Juice Shop challenge key words -> CWE (first match wins, so specific words come first)
    "chatbot": "1427", "promptinjection": "1427", "dockerimage": "1104", "passkeysignature": "347",
    "passkeycredential": "287", "sqli": "89", "union": "89", "nosql": "943", "xss": "79", "redirect": "601", "directorylisting": "548",
    "accesslog": "548", "localxss": "79", "dbschema": "89", "forged": "20", "resetpassword": "640",
    "weakpassword": "521", "adminsection": "284", "scoreboard": "284", "loginadmin": "89", "loginjim": "89",
    "loginbender": "89", "ephemeral": "89", "christmas": "89", "exposedmetrics": "200", "registeradmin": "915",
    "restfulxss": "79", "unsignedjwt": "347", "jwt": "347", "web3": "200", "nft": "200", "password": "640",
    "basket": "639", "manipulatebasket": "639", "changeproduct": "284", "feedback": "639", "upload": "434",
    "xxe": "611", "rce": "94", "ssrf": "918", "deserial": "502", "csrf": "352", "captcha": "804",
    "kill": "1333", "noSqlCommand": "943", "redos": "1333", "hidden": "200", "token": "798", "hardcoded": "798",
}


def juice_shop_labels(repo: Path) -> list[Label]:
    """Every line its authors marked '// vuln-code-snippet vuln-line <challenge>' is a real vulnerability."""
    labels = []
    marker = re.compile(r"vuln-code-snippet\s+vuln-line\s+([\w ]+)")
    for p in repo.rglob("*"):
        if not p.is_file() or p.suffix not in (".ts", ".js", ".html", ".yml") or "node_modules" in p.parts:
            continue
        if "codefixes" in p.parts or "test" in p.parts:
            continue
        try:
            lines = p.read_text(encoding="utf-8").splitlines()
        except (UnicodeDecodeError, OSError):
            continue
        for i, line in enumerate(lines, 1):
            m = marker.search(line)
            if not m:
                continue
            key = m.group(1).split()[0]
            cwe = next((c for w, c in JUICE_CWE.items() if w.lower() in key.lower()), "0")
            labels.append(Label(p.relative_to(repo).as_posix(), i, cwe, True, note=key))
    return labels


ISSUEBLOT_CWE = {   # IssueBlot.NET "CTSECISSUE: <type>" -> CWE ("0" = any finding on that line counts)
    "DirectoryTraversal": "22", "OSCommandInjection": "78", "Command": "78", "ExecutableInjection": "78",
    "SQLInjection": "89", "LDAPInjection": "90", "LDAPResourceInjection": "90", "ReflectedXSS": "79",
    "ReflectedCrossSiteScripting": "79", "RemoteClientSideCodeInjection": "79", "OpenRedirect": "601",
    "XMLExternalEntityParsing": "611", "InsecureDeserialization": "502", "InsecureSerialization": "502",
    "InsecureCryptographicHash": "328", "InsecureSymmetricEncryptionMode": "327", "InsecurePBEWorkFactor": "916",
    "HardcodedPasswordInConfiguration": "798", "EmptyPasswordInConfiguration": "258",
    "InsecureDatabaseConnectionStrings": "798", "InsecurePasswordStorageFormsAuthentication": "256",
    "MissingSecureCookieAttribute": "614", "MissingHttpOnlyCookieAttribute": "1004", "HTTPCookieInjection": "113",
    "UnsafeDebugDirective": "489", "UnsafeTraceDirective": "215", "SensitiveInformationExposure": "200",
    "WCFUnsafeMetadataPublishing": "200", "CustomSSLValidation": "295", "WCFUnsafeCertificateValidation": "295",
    "InsecureCertificateValidationMode": "295", "UseofDangerousRegularExpressions": "1333",
    "PossibleInsecureFileUpload": "434", "InsecureDirectObjectReference": "639", "CrossSiteRequestForgery": "352",
    "ConnectionStringInjection": "99", "NetworkConnectionIdentifierInjection": "99",
    "UnsafeDatabaseResourceRelease": "404", "UnsafeStreamResourceRelease": "404", "InsecureReflection": "470",
    "InsecureLogging": "117", "WeakPasswordPolicy": "521", "WeakAccountPolicy": "521", "InsecureSessionTimeout": "613",
    "HTTPParameterOverloading": "235", "HTTPParameterPollution": "235", "ServerSideRequestForgery": "918",
    "CommandInjection": "78", "InsecureFileUpload": "434", "CookienotSentOverSSL": "614", "StoredXSS": "79",
    "InsecureRandomNumberGenerator": "330", "InsufficientEncryptionKeySize": "326",
    "UserDrivenInsecureHashAlgorithm": "328", "InsecureRSAPadding": "327", "CodeInjection": "95",
    "MVCViewCodeInjection": "95", "HeaderManipulation": "113", "MassAssignment": "915", "OpenInternalRedirect": "601",
    "InsecureCORSConfiguration": "942", "JSONInjection": "74",
}
ISSUEBLOT_MARK = re.compile(r"(?://|<!--|'|@\*|/\*)\s*CTSECISSUE\s*:?\s*([A-Za-z][^\n]*?)\s*(?:-->|\*@|\*/)?\s*$")
ISSUEBLOT_SKIP = ("Bulk",)       # 6,700 copies of the same three lines - would drown the score


def issueblot_labels(repo: Path, strip_to: Path | None = None) -> list[Label]:
    """IssueBlot.NET marks each planted weakness with a comment "CTSECISSUE: <type>" on the line above it
    (or at the end of the vulnerable line). With strip_to, also writes a copy with the markers removed and
    the line numbers unchanged."""
    labels = []
    for p in sorted(repo.rglob("*")):
        rel = p.relative_to(repo)
        if not p.is_file() or SKIP_PARTS.intersection(rel.parts) or ISSUEBLOT_SKIP[0] in rel.parts:
            continue
        dst = strip_to / rel if strip_to else None
        try:
            lines = p.read_text(encoding="utf-8-sig").splitlines()
        except (UnicodeDecodeError, OSError):
            if dst:
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(p.read_bytes())
            continue
        pending: list[str] = []
        out = []
        for i, line in enumerate(lines, 1):
            m = ISSUEBLOT_MARK.search(line)
            code = line[:m.start()].rstrip() if m else line
            if m:
                kind = re.sub(r"\s+", "", re.match(r"[A-Za-z ]+", m.group(1)).group(0))
                if code.strip():                                # marker after the code on the same line
                    labels.append(Label(rel.as_posix(), i, ISSUEBLOT_CWE.get(kind, "0"), True, note=kind))
                else:
                    pending.append(kind)
            elif code.strip() and pending:
                for kind in pending:
                    labels.append(Label(rel.as_posix(), i, ISSUEBLOT_CWE.get(kind, "0"), True, note=kind))
                pending = []
            out.append(code)
        if dst:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text("\n".join(out) + "\n", encoding="utf-8")
    return labels


# ----------------------------------------------------------------------------- scoring
def _same_file(label_file: str, finding_file: str) -> bool:
    a, b = label_file.strip("/").lower(), (finding_file or "").strip("/").lower()
    return bool(b) and (a == b or a.endswith("/" + b) or b.endswith("/" + a))


def _matches(label: Label, f) -> bool:
    if label.line == 0:                                              # dependency / whole-file label
        if label.note and getattr(f, "package", ""):
            return label.note.lower() == f.package.lower() or label.note.lower() in (f.message or "").lower()
        if not _same_file(label.file, f.file):
            return False
        return same_weakness({label.cwe}, _cwes(f.cwe) | _cwes(f.message)) or label.cwe == "0"
    if not _same_file(label.file, f.file) or abs((f.line or 0) - label.line) > NEAR:
        return False
    if label.cwe in INFRA or label.cwe == "0":
        return True
    return (same_weakness({label.cwe}, _cwes(f.cwe) | _cwes(f.rule_id))
            or _keyword_match(label.cwe, f.rule_id))


@dataclass
class Score:
    name: str
    labels: list[Label]
    extra_open: int = 0          # open findings that match no label (may still be real issues)

    def count(self, result: str) -> int:
        return sum(1 for l in self.labels if l.result == result)

    @property
    def real(self) -> int:
        return sum(1 for l in self.labels if l.real)

    @property
    def safe(self) -> int:
        return sum(1 for l in self.labels if not l.real)

    @property
    def recall(self) -> float:
        return self.count("FOUND") / self.real if self.real else 0.0

    @property
    def false_alarm_rate(self) -> float:
        return self.count("FALSE ALARM") / self.safe if self.safe else 0.0

    def as_text(self) -> str:
        out = [f"{self.name}: found {self.count('FOUND')} of {self.real} real vulnerabilities "
               f"({self.recall:.0%}), hidden by mistake {self.count('HIDDEN')}, missed {self.count('MISSED')}."]
        if self.safe:
            out.append(f"Safe look-alikes: {self.count('QUIET')} of {self.safe} correctly not reported, "
                       f"{self.count('FALSE ALARM')} false alarm(s).")
        return "\n".join(out)


def _assign(labels: list[Label], findings: list) -> dict[int, list]:
    """Each finding counts for the labelled line(s) nearest to it, so a finding on a vulnerable line
    does not also count as a false alarm on the safe twin two lines below."""
    hits: dict[int, list] = {}
    for f in findings:
        cand = [l for l in labels if _matches(l, f)]
        if not cand:
            continue
        lined = [l for l in cand if l.line]
        if lined:
            best = min(abs((f.line or 0) - l.line) for l in lined)
            cand = [l for l in lined if abs((f.line or 0) - l.line) == best] + [l for l in cand if not l.line]
        for l in cand:
            hits.setdefault(id(l), []).append(f)
    return hits


def score(name: str, labels: list[Label], open_findings: list, hidden_findings: list) -> Score:
    used: set[int] = set()
    open_hits, hidden_hits = _assign(labels, open_findings), _assign(labels, hidden_findings)
    for l in labels:
        hit_open = open_hits.get(id(l), [])
        if l.real:
            if hit_open:
                l.result, l.by = "FOUND", sorted({f.rule_id for f in hit_open})
                used.update(id(f) for f in hit_open)
            else:
                hit_hidden = hidden_hits.get(id(l), [])
                l.result = "HIDDEN" if hit_hidden else "MISSED"
                l.by = sorted({f"{f.rule_id} (set aside: {f.filtered_by or 'AI'})" for f in hit_hidden})
        else:
            l.result = "FALSE ALARM" if hit_open else "QUIET"
            l.by = sorted({f.rule_id for f in hit_open})
            used.update(id(f) for f in hit_open)
    extra = sum(1 for f in open_findings if id(f) not in used)
    return Score(name, labels, extra)


def write_scorecard(s: Score, path: Path) -> None:
    """A CSV the user can open in Excel: one row per labelled line."""
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Result", "File", "Line", "CWE", "Real vulnerability", "Note", "Matched by"])
        order = {"MISSED": 0, "HIDDEN": 1, "FALSE ALARM": 2, "FOUND": 3, "QUIET": 4}
        for l in sorted(s.labels, key=lambda l: (order.get(l.result, 9), l.file, l.line)):
            w.writerow([l.result, l.file, l.line or "", f"CWE-{l.cwe}", "yes" if l.real else "no (safe)",
                        l.note, "; ".join(l.by)])


# ----------------------------------------------------------------------------- test projects
SKIP_PARTS = {".git", "node_modules", "bower_components", "dist", "build", "coverage", ".angular", "vendor"}
JUICE_MARKER = re.compile(r"\s*(?://|#)\s*vuln-code-snippet\b.*$")


def prepare(src: Path, out_dir: Path, name: str | None = None) -> tuple[Path, Path, int]:
    """Make a scan-ready zip and an answers.json from a test project, removing anything that would give
    the answers away (our @VULN/@SAFE labels, Juice Shop's vuln-code-snippet comments).
    Understands: a CodeSentinel-Bench labelled source tree, OWASP Juice Shop, OWASP Benchmark (Java/Python)."""
    import shutil
    import tempfile
    import zipfile
    src, out_dir = Path(src), Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    name = name or src.name
    tmp = Path(tempfile.mkdtemp(prefix="csbench-"))
    clean = tmp / name
    try:
        if (src / "data" / "static" / "codefixes").is_dir():                       # OWASP Juice Shop
            labels = juice_shop_labels(src)
            for p in src.rglob("*"):
                rel = p.relative_to(src)
                if not p.is_file() or SKIP_PARTS.intersection(rel.parts) or rel.parts[:3] == ("data", "static", "codefixes") \
                        or rel.parts[0] in ("test", "cypress"):
                    continue
                dst = clean / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                if p.suffix in (".ts", ".js", ".html", ".yml", ".yaml"):
                    try:
                        lines = p.read_text(encoding="utf-8").splitlines()
                        dst.write_text("\n".join(JUICE_MARKER.sub("", l) for l in lines) + "\n", encoding="utf-8")
                        continue
                    except UnicodeDecodeError:
                        pass
                shutil.copy2(p, dst)
            title = "OWASP Juice Shop"
        elif any("CTSECISSUE" in p.read_text(encoding="utf-8", errors="ignore")
                 for p in list(src.rglob("*.cs"))[:400] if p.is_file()):              # IssueBlot.NET
            labels = issueblot_labels(src, clean)
            title = "IssueBlot.NET (C#)"
        elif any(src.glob("expectedresults-*.csv")):                                 # OWASP Benchmark
            csv_path = sorted(src.glob("expectedresults-*.csv"))[-1]
            labels = owasp_benchmark_labels(csv_path, src)
            for p in src.rglob("*"):
                rel = p.relative_to(src)
                if p.is_file() and not SKIP_PARTS.intersection(rel.parts) and not p.name.startswith("expectedresults") \
                        and rel.parts[0] not in ("results", "scorecard", "tools"):
                    (clean / rel).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(p, clean / rel)
            title = f"OWASP Benchmark ({csv_path.stem.replace('expectedresults-', 'v')})"
        else:                                                                        # our own @VULN/@SAFE labels
            deps_file = src / "bench-deps.json"
            deps = json.loads(deps_file.read_text(encoding="utf-8")) if deps_file.is_file() else None
            labels = build_bench(src, clean, deps)
            title = name
        if not labels:
            raise ValueError(f"No answer key found in {src} (no @VULN labels, Juice Shop markers or expectedresults csv).")
        zpath, apath = out_dir / f"{name}.zip", out_dir / f"{name}-answers.json"
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
            for p in sorted(clean.rglob("*")):
                if p.is_file():
                    z.write(p, p.relative_to(tmp).as_posix())
        save_answers(labels, apath, title)
        return zpath, apath, len(labels)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
