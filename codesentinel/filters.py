"""Step 2: rule-based false-positive filters.

Each filter looks at one finding and either returns a reason (string) to mark it
as a likely false positive, or None. Filters never delete anything: the finding
gets verdict "fp_rule" plus the reason, so an auditor can see what was hidden
and why.

Golden rule: when unsure, keep the finding. A hidden real vulnerability is far
worse than one extra line of noise.
"""
from __future__ import annotations

import fnmatch
import json
import re
import tomllib
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .models import Finding

# ---------------------------------------------------------------- 1. test / vendor paths
NON_PROD_DIRS = {
    "test", "tests", "__tests__", "testing", "spec", "specs", "fixtures", "__mocks__",
    "mocks", "e2e", "cypress", "example", "examples", "sample", "samples", "docs", "doc",
    "vendor", "third_party", "third-party", "node_modules", "bower_components",
    ".venv", "venv", "site-packages",
}
NON_PROD_FILES = [
    "test_*.py", "*_test.py", "conftest.py", "*_test.go", "*.test.js", "*.test.ts",
    "*.test.jsx", "*.test.tsx", "*.spec.js", "*.spec.ts", "*.spec.jsx", "*.spec.tsx",
    "*Test.java", "*Tests.java", "*.min.js",
]


def _non_prod_reason(file: str) -> str | None:
    if not file:
        return None
    parts = file.replace("\\", "/").lower().split("/")
    hit = next((p for p in parts[:-1] if p in NON_PROD_DIRS), None)
    if hit:
        return f"In a non-production folder ('{hit}/') - not shipped to users"
    pat = next((p for p in NON_PROD_FILES if fnmatch.fnmatch(parts[-1], p.lower())), None)
    if pat:
        return f"Test or minified file (matches '{pat}')"
    return None


def non_prod_path(f: Finding, ctx: "Context") -> str | None:
    if f.rule_id.startswith(("codesentinel.app.", "codesentinel.lib.")):
        return None                     # CodeSentinel's own whole-app / library-version checks point at these files
    if f.category in ("secret", "sca"):
        # Secrets have their own test-file rule below; SCA paths are lockfiles.
        return None
    return _non_prod_reason(f.file)


# ---------------------------------------------------------------- 1a. scanner report files
REPORT_FILE_PATTERNS = ["*.sarif", "*.sarif.json", "findings.json", "gitleaks-report*.json",
                        "trivy-results*.json", "semgrep*.json"]


def scanner_report(f: Finding, ctx: "Context") -> str | None:
    """A secret inside an old scan report is a copy of a finding, not new source code.
    (The original location in the code is reported on its own.)"""
    name = f.file.rsplit("/", 1)[-1].lower()
    if any(fnmatch.fnmatch(name, p) for p in REPORT_FILE_PATTERNS):
        return "Inside a security-scanner report file - a copy of a finding, not source code"
    return None


# ---------------------------------------------------------------- 1b. generic secrets in test code
# Rules that match "anything that looks random" rather than one provider's key format.
# In test code these are almost always fixtures (test JWTs, 2FA test codes, fake passwords).
GENERIC_SECRET_RULES = {
    "generic-api-key", "jwt", "detected-jwt-token", "detected-generic-secret",
    "B105", "B106", "B107", "hardcoded-password", "hardcoded_password",
}


def _short_rule(rule_id: str) -> str:
    return rule_id.rsplit(".", 1)[-1]


def test_fixture_secret(f: Finding, ctx: "Context") -> str | None:
    """Hide a secret in test code ONLY if every rule that flagged it is generic.
    A provider-specific key (AWS, Stripe, Slack, GitHub, private key...) in a test
    file is still reported: those are the test-file leaks that matter."""
    if f.category != "secret":
        return None
    where = _non_prod_reason(f.file)
    if not where:
        return None
    rules = {_short_rule(m["rule_id"]) for m in f.merged} or {_short_rule(f.rule_id)}
    if rules <= GENERIC_SECRET_RULES:
        spot = re.search(r"\('([^']+)'\)", where)          # the folder or file pattern
        return f"Generic secret pattern in test code ({spot.group(1) if spot else 'test file'}) - likely a test fixture"
    return None


# ---------------------------------------------------------------- 2. import-only warnings
# Bandit B401-B413 only say "this module was imported". When the module is
# actually used dangerously, Bandit reports that call separately (e.g. B602).
IMPORT_ONLY_RULES = {f"B4{n:02d}" for n in range(1, 14)}


def import_only(f: Finding, ctx: "Context") -> str | None:
    rules = {m["rule_id"] for m in f.merged} or {f.rule_id}
    if rules <= IMPORT_ONLY_RULES:
        return "Import-only warning; any dangerous use is reported as its own finding"
    return None


# ---------------------------------------------------------------- 3. placeholder secrets
CODE_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".cs", ".java", ".kt", ".go", ".rb", ".php",
                 ".scala", ".swift", ".vb"}
PLACEHOLDER_WORDS = (
    "example", "changeme", "change_me", "placeholder", "dummy", "sample", "your_",
    "your-", "xxxx", "****", "redacted", "insert", "todo", "fixme", "<", "${", "{{",
)
KNOWN_FAKE = {
    "AKIAIOSFODNN7EXAMPLE",                          # AWS docs example key
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",      # AWS docs example secret
}
QUOTED_RE = re.compile(r"""["']([^"']{6,})["']""")
ENV_LOOKUP_RE = re.compile(r"os\.environ|os\.getenv|process\.env|System\.getenv|getenv\(|config\(", re.I)
ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
# Public values that look random but are not secrets
PUBLIC_VALUE_RES = {
    "public blockchain address": re.compile(r"^0x[0-9a-fA-F]{40}$"),
}


def _secret_line(f: Finding, ctx: "Context") -> str:
    if ctx.repo and f.file and f.line:
        p = ctx.repo / f.file
        if p.is_file():
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            if 0 < f.line <= len(lines):
                return lines[f.line - 1]
    return ""


def collect_secret_values(findings: list[Finding], repo: str | Path | None) -> set[str]:
    """Every secret value seen in this scan: Gitleaks matches plus quoted values on
    lines that any secret rule flagged. Used to mask them in saved reports."""
    ctx = Context(repo=Path(repo) if repo else None)
    values = set()
    for f in findings:
        if f.category != "secret":
            continue
        if f.match:
            values.add(f.match.strip())
        values.update(v.strip() for v in QUOTED_RE.findall(_secret_line(f, ctx)))
    return {v for v in values if len(v) >= 6}


def placeholder_secret(f: Finding, ctx: "Context") -> str | None:
    if f.category != "secret":
        return None
    line = _secret_line(f, ctx)
    candidates = [f.match] if f.match else QUOTED_RE.findall(line)
    if not f.match and line and ENV_LOOKUP_RE.search(line):
        # os.environ["DB_PASS"] -> only variable names in quotes = read at runtime.
        # os.getenv("KEY", "s3cr3t-default") still has a real value -> keep it.
        if all(ENV_NAME_RE.match(c) for c in candidates):
            return "Value is read from an environment variable, not hard-coded"
    if not candidates:
        return None
    for label, rx in PUBLIC_VALUE_RES.items():
        if all(rx.match(c.strip()) for c in candidates):
            return f"Value is a {label} - public by design, not a secret"
    for value in candidates:
        v = value.strip()
        low = v.lower()
        if v in KNOWN_FAKE:
            continue
        if any(w in low for w in PLACEHOLDER_WORDS):
            # "changeme-super-secret-jwt" written in server.js IS the live key until someone changes it - a
            # default credential the app ships with. Only a bare "changeme" or a template file is a placeholder.
            if ("changeme" in low or "change_me" in low) and low not in ("changeme", "change_me") \
                    and Path(f.file).suffix.lower() in CODE_SUFFIXES and not _non_prod_reason(f.file) \
                    and not re.search(r"(example|sample|template|\.dist)", f.file, re.I):
                return None
            continue
        if len(set(v)) <= 3:                       # "aaaaaaaa", "12121212"
            continue
        # Note: a weak but real value like "password" or "admin123" is NOT hidden -
        # a hard-coded default credential is a real finding.
        return None                                # at least one value looks real -> keep
    return "Secret value is a placeholder or documented example, not a real credential"


# ---------------------------------------------------------------- 4. dev-only dependencies
DEV_REQ_FILES = [
    "requirements-dev*.txt", "requirements_dev*.txt", "dev-requirements*.txt",
    "requirements-test*.txt", "test-requirements*.txt", "requirements/dev*.txt",
    "requirements/test*.txt",
]
DEV_GROUPS = {"dev", "test", "tests", "lint", "docs", "typing"}
REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "site-packages"}


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower().strip()


def _walk(repo: Path, pattern: str):
    for p in repo.rglob(pattern):
        if not SKIP_DIRS.intersection(p.relative_to(repo).parts):
            yield p


def _req_names(path: Path) -> set[str]:
    names = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.split("#", 1)[0]
        if line.strip().startswith("-"):           # -r other.txt, -e ., --index-url
            continue
        m = REQ_NAME_RE.match(line)
        if m:
            names.add(_norm(m.group(1)))
    return names


def _deps_from_pep508(items) -> set[str]:
    out = set()
    for d in items or []:
        m = REQ_NAME_RE.match(str(d))
        if m:
            out.add(_norm(m.group(1)))
    return out


def collect_dependencies(repo: Path) -> tuple[set[str], set[str]]:
    """Return (production deps, dev-only deps) declared anywhere in the repo."""
    prod, dev = set(), set()
    # Python requirements files
    for p in _walk(repo, "*.txt"):
        rel = p.relative_to(repo).as_posix().lower()
        if not ("requirements" in rel or "constraints" in rel):
            continue
        is_dev = any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(p.name.lower(), pat)
                     for pat in DEV_REQ_FILES)
        (dev if is_dev else prod).update(_req_names(p))
    # pyproject.toml (PEP 621 + Poetry)
    for p in _walk(repo, "pyproject.toml"):
        try:
            data = tomllib.loads(p.read_text(encoding="utf-8", errors="replace"))
        except tomllib.TOMLDecodeError:
            continue
        proj = data.get("project", {})
        prod |= _deps_from_pep508(proj.get("dependencies"))
        for group, items in (proj.get("optional-dependencies") or {}).items():
            (dev if group.lower() in DEV_GROUPS else prod).update(_deps_from_pep508(items))
        poetry = data.get("tool", {}).get("poetry", {})
        prod |= {_norm(k) for k in (poetry.get("dependencies") or {}) if k.lower() != "python"}
        dev |= {_norm(k) for k in (poetry.get("dev-dependencies") or {})}
        for group, body in (poetry.get("group") or {}).items():
            target = dev if group.lower() in DEV_GROUPS else prod
            target |= {_norm(k) for k in (body.get("dependencies") or {})}
    # Node package.json
    for p in _walk(repo, "package.json"):
        try:
            data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        for key in ("dependencies", "peerDependencies", "optionalDependencies"):
            prod |= {_norm(k) for k in (data.get(key) or {})}
        dev |= {_norm(k) for k in (data.get("devDependencies") or {})}
    return prod, dev - prod                        # used in prod anywhere -> not dev-only


def dev_only_dependency(f: Finding, ctx: "Context") -> str | None:
    if f.category != "sca" or not f.package:
        return None
    name = _norm(f.package)
    if name in ctx.dev_deps:
        return f"'{f.package}' is a development/test dependency only - not shipped to production"
    return None


# ---------------------------------------------------------------- 5. suppression file
IGNORE_FILE = ".codesentinel-ignore.yml"


@dataclass
class Suppression:
    reason: str
    fingerprint: str = ""
    rule: str = ""
    path: str = ""
    expires: date | None = None
    source: str = IGNORE_FILE


def load_suppressions(ignore_file: Path | None, warnings: list[str]) -> list[Suppression]:
    if ignore_file is None or not ignore_file.is_file():
        return []
    import yaml                                    # PyYAML
    name = ignore_file.name
    try:
        raw = yaml.safe_load(ignore_file.read_text(encoding="utf-8")) or []
    except yaml.YAMLError as e:
        warnings.append(f"{name}: could not be read ({e.__class__.__name__}) - no suppressions applied")
        return []
    if not isinstance(raw, list):
        warnings.append(f"{name}: must be a list of entries starting with '- ' - no suppressions applied")
        return []
    out = []
    for i, e in enumerate(raw, 1):
        if not isinstance(e, dict) or not str(e.get("reason", "")).strip():
            warnings.append(f"{name} entry {i}: ignored - every entry needs a 'reason'")
            continue
        if not (e.get("fingerprint") or e.get("rule") or e.get("path")):
            warnings.append(f"{name} entry {i}: ignored - needs fingerprint, rule or path")
            continue
        exp = e.get("expires")
        if isinstance(exp, str):
            exp = date.fromisoformat(exp)
        if exp and exp < date.today():
            warnings.append(f"{name} entry {i}: expired on {exp} - finding is shown again")
            continue
        out.append(Suppression(reason=str(e["reason"]).strip(), fingerprint=str(e.get("fingerprint", "")),
                               rule=str(e.get("rule", "")), path=str(e.get("path", "")).replace("\\", "/"),
                               expires=exp, source=name))
    return out


def suppressed_by_file(f: Finding, ctx: "Context") -> str | None:
    rules = {m["rule_id"] for m in f.merged} | {_short_rule(m["rule_id"]) for m in f.merged}
    rules |= {f.rule_id, f.cve, f.cwe}
    for s in ctx.suppressions:
        if s.fingerprint and s.fingerprint != f.fingerprint:
            continue
        if s.rule and s.rule not in rules:
            continue
        if s.path and not fnmatch.fnmatch(f.file, s.path):
            continue
        until = f" (until {s.expires})" if s.expires else ""
        return f"Suppressed in {s.source}: {s.reason}{until}"
    return None


# ---------------------------------------------------------------- run them all
@dataclass
class Context:
    repo: Path | None
    dev_deps: set = field(default_factory=set)
    suppressions: list = field(default_factory=list)
    warnings: list = field(default_factory=list)


LOCK_FILES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lock", "bun.lockb")


def lockfile_pinned(f: Finding, ctx: "Context") -> str | None:
    """'Use exact versions in package.json' warnings are moot when a lock file pins every version."""
    if "package-dependencies-check" not in f.rule_id or not ctx.repo or not f.file:
        return None
    folder = (ctx.repo / f.file).parent
    lock = next((n for n in LOCK_FILES if (folder / n).is_file()), None)
    return f"Versions are pinned by {lock} (lock file present)" if lock else None


_ESCAPED_REGEX = re.compile(r"""["'`]\\{1,2}\$&["'`]|escapeRegExp|escape-string-regexp|escapeRegex|"""
                            r"""lodash\.escaperegexp|re\.escape\(|Pattern\.quote\(|preg_quote\(|Regexp\.escape""")


def regex_input_escaped(f: Finding, ctx: "Context") -> str | None:
    """ReDoS warning on new RegExp(input) when the input was escaped first - it can only match literally."""
    if f.cwe != "CWE-1333" or not ctx.repo or not f.file:
        return None
    try:
        lines = (ctx.repo / f.file).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    window = "\n".join(lines[max(0, f.line - 8):f.line + 1])
    return "Input is escaped before the RegExp is built (matches literally)" if _ESCAPED_REGEX.search(window) else None


# ---------------------------------------------------------------- 1b. context checks for noisy weakness classes
def _window(f: Finding, ctx: "Context", before: int, after: int) -> str | None:
    if not ctx.repo or not f.file or not f.line:
        return None
    try:
        lines = (ctx.repo / f.file).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    return "\n".join(lines[max(0, f.line - 1 - before):f.line + after])


_SECURITY_USE = re.compile(r"(?i)otp|token|passw|pwd|secret|\bkey|api_?key|salt|nonce|session|csrf|xsrf|reset|"
                           r"verif|auth|captcha|\bpin\b|\bcode\b|txn|transaction|order_?id|orderid|payment|"
                           r"invoice|ref(?:erence)?_?(?:no|id)|voucher|coupon|uuid|guid|hash|sign|crypt|cookie|remember|"
                           r"set_cookie|setcookie|\bid\b")


_FUNC_DECL = re.compile(r"\b(?:function|def|func|public|private|protected|internal|static|async)\b[^=;{]*\(|"
                        r"^\s*(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?\(")


def randomness_not_for_security(f: Finding, ctx: "Context") -> str | None:
    """rand()/Math.random() used for display, colours, delays or file names - not for anything an attacker must
    not guess. Kept when the value is named or used like an OTP, token, password, ID or payment reference."""
    if f.cwe not in ("CWE-330", "CWE-338") or f.category != "sast":
        return None
    w = _window(f, ctx, 0, 15)          # follow the value a little further: it is often stored ~10 lines later
    if w is None:
        return None
    lines = w.splitlines()
    if not lines or _SECURITY_USE.search(lines[0]):
        return None
    m = re.search(r"([$\w.\[\]'\"-]+)\s*(?:=|:)\s*[^=]", lines[0])     # the variable that receives the value
    var = m.group(1).split("[")[0].strip() if m else ""
    if not var:                                       # new Random().nextBytes(bytes): the array is filled in place
        m = re.search(r"\.next\w*\(\s*(\w+)\s*\)", lines[0])
        var = m.group(1) if m else ""
    if var and any(var in l and _SECURITY_USE.search(l) for l in lines[1:]):
        return None                                   # e.g. $n = mt_rand(); ... $_SESSION['captcha'] = $n;
    above = (_window(f, ctx, 40, 0) or "").splitlines()       # includes the line itself (one-line methods)
    sig = next((l for l in reversed(above) if _FUNC_DECL.search(l)), "")
    if _SECURITY_USE.search(sig):
        return None                                   # inside e.g. GenerateOTP() / createToken()
    return "Random value is not used for anything security-related (no token, OTP, password, ID or payment reference)"


_NON_SECURITY_HASH = re.compile(r"(?i)cache|etag|checksum|file_?name|filename|avatar|gravatar|dedup|fingerprint_"
                                r"|color|colour|asset|version|integrity check|md5_file|sha1_file|unique file|\$file\b|upload|"
                                r"image|img|\.(?:jpe?g|png|gif|pdf|csv|xlsx?)\b")
_SECURITY_HASH = re.compile(r"(?i)passw|pwd|secret|token|sign|auth|otp|session|hmac|salt|api_?key")


def hash_not_for_security(f: Finding, ctx: "Context") -> str | None:
    """MD5/SHA-1 used for cache keys, file names or checksums is not a cryptographic weakness."""
    if f.cwe not in ("CWE-327", "CWE-328", "CWE-916") or f.category != "sast":
        return None
    w = _window(f, ctx, 0, 0)
    if w is None or _SECURITY_HASH.search(w):
        return None
    return "Hash used for a non-security purpose (cache key, file name or checksum)" if _NON_SECURITY_HASH.search(w) else None


_SAFE_EXPR = re.compile(r"""(?x)^\s*(?:
      [\d.]+                                                   # number
    | ['"][^'"<>]*['"]                                          # plain string without markup
    | [\w.$\[\]'"]+\.(?:toFixed|toLocaleString|toPrecision|length)\b.*   # numeric formatting / length
    | (?:parseInt|parseFloat|Number|Math\.\w+|encodeURIComponent|encodeURI|escapeHtml|escapeHTML|htmlEscape|
         _\.escape|DOMPurify\.sanitize|he\.encode|sanitize\w*|esc|htmlspecialchars|htmlentities|json_encode|
         number_format|intval|count|date)\s*\(.*
    | [\w$]*(?:index|idx|count|total|num|len|length|amount|qty|i|j|k|page|percent|width|height)[\w$]*
    )\s*$""")


def html_sink_only_safe_values(f: Finding, ctx: "Context") -> str | None:
    """innerHTML / .html() / echo flagged, but every value written is a number, a fixed string or already escaped."""
    if f.cwe not in ("CWE-79", "CWE-80") or f.category != "sast":
        return None
    w = _window(f, ctx, 0, 0)
    if not w:
        return None
    parts = re.findall(r"\$\{([^}]*)\}", w)                          # template literal values
    m = re.search(r"(?:innerHTML|outerHTML)\s*\+?=\s*(.*)$|\.(?:html|append|prepend)\s*\((.*)\)\s*;?\s*$", w)
    if m and not parts:
        expr = (m.group(1) or m.group(2) or "").rstrip(";")
        parts = [x for x in re.split(r"\s\+\s|\+(?=\s*[\w$(])", expr)]
        parts = [x for x in parts if not re.fullmatch(r"""\s*(['"`])[^'"`]*\1\s*""", x)]  # drop literal pieces
    if not parts:
        return None
    return ("Only numbers, fixed text or escaped values are written into the page"
            if all(_SAFE_EXPR.match(x) for x in parts) else None)


_PARAM_BIND = re.compile(r"Parameters\.Add|AddWithValue|bindParam|bindValue|bind_param|\.set(?:String|Int|Long|Object)\s*\(|"
                         r"SqlParameter\(|new\s+\w*Parameter\(")
_SQL_BUILT = re.compile(r"""["']\s*\+\s*(?!["'])\w|\$@?"[^"]*\{(?!\s*\d)|string\.Format\s*\(|\.Append\s*\(\s*(?!["'])\w|"""
                        r"""String\.Concat|\.\s*\$\w+|\{\$\w+""")


def sql_parameterised(f: Finding, ctx: "Context") -> str | None:
    """SQL flagged, but the values are passed as bound parameters and the query text has no variables in it."""
    if f.cwe != "CWE-89" or f.category != "sast":
        return None
    after = _window(f, ctx, 0, 8)
    before = _window(f, ctx, 25, 0)
    if after is None or before is None or not _PARAM_BIND.search(after):
        return None
    lines = after.splitlines()
    first = lines[0]
    if _SQL_BUILT.search(first):
        return None                                   # query text joined right here: "... '" + id + "'"
    m = re.search(r"\(\s*(\w+)\s*[,)]", first)                             # new SqlCommand(updateQuery, con)
    if not m and first.rstrip().endswith("(") and len(lines) > 1:            # prepareStatement(\n    sql, ...
        m = re.match(r"\s*(\w+)\s*[,)]", lines[1])
    var = m.group(1) if m else ""
    if not var and not re.search(r"\(\s*[\"'@$]", first):
        return None                                   # cannot tell where the query text comes from - keep it
    built = [l for l in before.splitlines() if var and re.search(rf"\b{re.escape(var)}\b\s*(?:\+?=)", l)]
    if any(_SQL_BUILT.search(l) for l in built) or (not var and _SQL_BUILT.search(after.splitlines()[0])):
        return None                                   # query text still built from variables
    return "Values are bound as SQL parameters, and the query text contains no variables"


# ---------------------------------------------------------------- 1c. third-party libraries copied into the source
VENDOR_LIB_DIRS = {"plugins", "plugin", "vendor", "vendors", "libs", "bower", "jspm_packages", "external",
                   "externals", "third-party", "thirdparty", "third_party"}
PUBLIC_DIRS = {"assets", "public", "static", "wwwroot", "scripts", "content", "web", "www", "resources", "js",
               "admindash", "theme", "themes", "template", "templates"}
LIB_EXT = {".js", ".mjs", ".css", ".scss", ".map"}
# well-known libraries people copy into assets/js without a "plugins" folder
KNOWN_LIBS = re.compile(r"(?i)^(?:jquery|datatables?|dataTables\.\w+|bootstrap|chart|moment|lodash|underscore|select2|"
                        r"toastr|sweetalert2?|popper|fullcalendar|summernote|ckeditor|tinymce|dropzone|apexcharts|"
                        r"echarts|highcharts|d3|leaflet|axios|vue|react|angular|knockout|backbone|handlebars|mustache|"
                        r"perfect-scrollbar|slick|owl\.carousel|swiper|feather|font-?awesome|pace|metismenu|waves|"
                        r"simplebar|flatpickr|daterangepicker|bootstrap-datepicker|jszip|pdfmake|vfs_fonts|xlsx|"
                        r"html2canvas|jspdf|sortable|dragula|nouislider|inputmask|cleave|quill|clipboard|prism|"
                        r"highlight|codemirror|ace|hammer|gsap|three|socket\.io|signalr)(?:[.-][\w.-]*)?\.(?:min\.)?(?:js|css)$")
LIB_BANNER = re.compile(r"(?is)\A\s*(?:/\*!?|//!?|\*)[\s\S]{0,600}?(?:@license|\(c\)|©|copyright|licensed under|"
                        r"released under)[\s\S]{0,200}?(?:\bMIT\b|Apache|\bBSD\b|\bGPL|\bISC\b|\bMPL\b|jquery\.org/license|opensource\.org|"
                        r"\b[\w-]+\.(?:net|org|com|io)/licen[sc]e)")


def vendored_library(rel: str, root: Path | None = None) -> str | None:
    """Name of the third-party library a file belongs to (copied into the project, e.g. assets/plugins/lobibox/),
    or None for the team's own code."""
    parts = rel.replace("\\", "/").split("/")
    low = [x.lower() for x in parts]
    if Path(parts[-1]).suffix.lower() not in LIB_EXT:
        return None
    for i, d in enumerate(low[:-1]):
        if (d in VENDOR_LIB_DIRS or (d == "lib" and "src" not in low[:i])) and any(x in PUBLIC_DIRS for x in low[:i]):
            return parts[i + 1] if i + 1 < len(parts) - 1 else Path(parts[-1]).stem.split(".")[0]
    name = parts[-1]
    in_assets = any(x in PUBLIC_DIRS or x in VENDOR_LIB_DIRS for x in low[:-1])
    if name.lower().endswith((".min.js", ".min.css")) or (in_assets and KNOWN_LIBS.match(name)):
        return re.split(r"[.-]\d|\.min\.|\.(?:js|css)$", name)[0] or Path(name).stem
    if root is not None:
        try:
            with open(Path(root) / rel, encoding="utf-8", errors="replace") as fh:
                head = fh.read(1500)
        except OSError:
            return None
        if LIB_BANNER.search(head) and re.search(r"\bv?\d+\.\d+(?:\.\d+)?\b", head):
            return Path(parts[-1]).stem.split(".")[0]
    return None


def third_party_library(f: Finding, ctx: "Context") -> str | None:
    if f.category != "sast" or not f.file or f.rule_id.startswith(("codesentinel.app.", "codesentinel.lib.")):
        return None
    lib = vendored_library(f.file, ctx.repo)
    if lib:
        return (f"Inside the third-party library '{lib}' copied into the project, not the team's own code - update "
                "the library to its latest release instead of editing it (see 'Third-party libraries copied into "
                "the source')")
    return None


# ---------------------------------------------------------------- program started without a shell
NO_SHELL_RULES = {"B603", "B607"}       # Bandit: "subprocess call - check for untrusted input", "partial path"
SHELL_TRUE_RE = re.compile(r"shell\s*=\s*True")


def subprocess_without_shell(f: Finding, ctx: "Context") -> str | None:
    """subprocess.run(["ping", "-c", "1", host]) - the program is fixed and arguments are passed as a list with
    no shell, so a user value cannot add commands. Bandit still notes it (B603/B607) as a reminder only."""
    rules = {m["rule_id"] for m in f.merged} or {f.rule_id}
    if not rules <= NO_SHELL_RULES:
        return None
    line = _secret_line(f, ctx)
    if not line or SHELL_TRUE_RE.search(line):
        return None
    return "Program started with a fixed name and an argument list, without a shell - no command injection"


FILTERS = [suppressed_by_file, scanner_report, non_prod_path, test_fixture_secret, import_only,
           placeholder_secret, dev_only_dependency, lockfile_pinned, regex_input_escaped, third_party_library,
           randomness_not_for_security, hash_not_for_security, html_sink_only_safe_values, sql_parameterised,
           subprocess_without_shell]
FILTER_LABELS = {
    "suppressed_by_file": "Accepted in ignore file",
    "scanner_report": "Inside an old scanner report",
    "non_prod_path": "Test, vendor or minified code",
    "test_fixture_secret": "Generic secret pattern in test code",
    "import_only": "Import-only warning",
    "placeholder_secret": "Placeholder, example or public value",
    "dev_only_dependency": "Dev/test-only dependency",
    "lockfile_pinned": "Versions pinned by a lock file",
    "regex_input_escaped": "Regex input escaped",
    "third_party_library": "Third-party library copied into the source",
    "randomness_not_for_security": "Random value not used for security",
    "hash_not_for_security": "Hash not used for security",
    "html_sink_only_safe_values": "Only safe values written to the page",
    "sql_parameterised": "SQL values bound as parameters",
    "subprocess_without_shell": "Program started without a shell",
}


def apply_filters(findings: list[Finding], repo: str | Path | None,
                  ignore_file: str | Path | None = None) -> Context:
    """ignore_file: your own accepted-risk file (keeps the client repo untouched).
    Default: <repo>/.codesentinel-ignore.yml if it exists."""
    repo_path = Path(repo) if repo else None
    ctx = Context(repo=repo_path)
    if repo_path and repo_path.is_dir():
        _, ctx.dev_deps = collect_dependencies(repo_path)
    if ignore_file:
        ig = Path(ignore_file)
        if not ig.is_file():
            ctx.warnings.append(f"Ignore file not found: {ig}")
        ctx.suppressions = load_suppressions(ig, ctx.warnings)
    elif repo_path:
        ctx.suppressions = load_suppressions(repo_path / IGNORE_FILE, ctx.warnings)
    for f in findings:
        for flt in FILTERS:
            reason = flt(f, ctx)
            if reason:
                f.verdict = "fp_rule"
                f.reasons.append(reason)
                f.filtered_by = flt.__name__
                break                              # first matching reason is enough
    return ctx
