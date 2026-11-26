import re
import subprocess
from pathlib import Path

SECRET_PATTERNS = [
    ("github token", r"ghp_[A-Za-z0-9]{20,}", "Remove the token and rotate it."),
    ("github fine token", r"github_pat_[A-Za-z0-9_]{20,}", "Remove the token and rotate it."),
    ("openai key", r"sk-[A-Za-z0-9]{20,}", "Remove the key and rotate it."),
    ("aws key", r"AKIA[0-9A-Z]{16}", "Remove the key and rotate it."),
    ("google key", r"AIza[0-9A-Za-z_-]{35}", "Remove the key and rotate it."),
    (
        "assigned secret",
        r"(?i)(api[_-]?key|secret|token)\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
        "Move the value to an environment variable.",
    ),
]

CORS_PATTERNS = [
    (r"allow_origins\s*=\s*\[\s*['\"]\*['\"]", "Restrict this to the origins you actually use."),
    (r"Access-Control-Allow-Origin['\"]?\s*:\s*['\"]\*", "Restrict this to the origins you actually use."),
]

ANALYTICS_PATTERNS = [
    (r"googletagmanager", "Tracking script found. Confirm this is intended."),
    (r"gtag\(", "Tracking script found. Confirm this is intended."),
    (r"google-analytics", "Tracking script found. Confirm this is intended."),
    (r"mixpanel", "Tracking script found. Confirm this is intended."),
    (r"hotjar", "Tracking script found. Confirm this is intended."),
]

SENSITIVE_NAMES = [
    (".env", "high", "Remove this file and use environment variables on the host."),
    (".git-credentials", "high", "Remove this file and rotate any stored credentials."),
    ("credentials.json", "high", "Remove this file and rotate any stored credentials."),
]

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
TEXT_SUFFIXES = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".html", ".css", ".scss", ".json",
    ".yml", ".yaml", ".md", ".txt", ".toml", ".env", ".ini", ".cfg",
    ".sh", ".ps1", ".bat", ".tf", ".xml", ".properties", ".conf", ".sql",
    ".java", ".go", ".rs", ".php", ".rb", ".c", ".cpp", ".h",
}
MAX_FILE_BYTES = 2 * 1024 * 1024


def _finding(severity, kind, location, advice):
    return {"severity": severity, "kind": kind, "location": location, "advice": advice}


def scan_git(path):
    findings = []
    try:
        result = subprocess.run(
            ["git", "-C", str(path), "log", "--format=%ae"],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return findings

    if result.returncode != 0:
        return findings

    emails = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    exposed = [e for e in emails if "users.noreply.github.com" not in e.lower()]
    if exposed:
        findings.append(
            _finding(
                "medium",
                "commit email",
                "{} commits with a non-noreply author email (values hidden)".format(len(exposed)),
                "Enable GitHub email privacy and use the noreply address for new commits.",
            )
        )
    return findings


def scan_path(path, exclude=()):
    root = Path(path).resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError("Give an existing folder")

    excluded = tuple(exclude or ())
    findings = []
    files_scanned = 0

    for file_path in root.rglob("*"):
        if not file_path.is_file():
            continue
        if any(part in SKIP_DIRS for part in file_path.parts):
            continue
        relative = file_path.relative_to(root).as_posix()
        if excluded and any(term in relative for term in excluded):
            continue

        for name, severity, advice in SENSITIVE_NAMES:
            if file_path.name == name or file_path.name.endswith(".pem"):
                findings.append(_finding(severity, "sensitive filename", relative, advice))

        if file_path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        if file_path.stat().st_size > MAX_FILE_BYTES:
            continue

        files_scanned += 1
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        for number, line in enumerate(lines, 1):
            for label, pattern, advice in SECRET_PATTERNS:
                if re.search(pattern, line):
                    findings.append(_finding("high", label, "{}:{}".format(relative, number), advice))
                    break
            for pattern, advice in CORS_PATTERNS:
                if re.search(pattern, line):
                    findings.append(_finding("medium", "open CORS", "{}:{}".format(relative, number), advice))
                    break
            for pattern, advice in ANALYTICS_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(_finding("low", "analytics", "{}:{}".format(relative, number), advice))
                    break

    findings.extend(scan_git(root))

    counts = {level: sum(1 for f in findings if f["severity"] == level) for level in ("high", "medium", "low")}
    verdict = "REVIEW" if findings else "CLEAN"

    return {
        "path": str(root),
        "files_scanned": files_scanned,
        "findings": findings,
        "counts": counts,
        "verdict": verdict,
    }
