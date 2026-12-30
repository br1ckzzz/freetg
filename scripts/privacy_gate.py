"""Privacy Gate & sidecar integrity verification script for FreeTG CI/Release."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from freetg import __version__
from freetg.desync import verify_sidecars

SCAN_EXTENSIONS = {".py", ".js", ".md", ".yml", ".yaml", ".spec", ".json", ".txt"}
SKIP_DIRS = {".git", "build", "dist", "__pycache__", ".venv", "node_modules", "graphify-out"}

FORBIDDEN_PATTERNS = (
    (re.compile(r"[A-Za-z]:\\Users\\(?!<USER>|runneradmin|Administrator|Public)[A-Za-z0-9._-]{3,}", re.I), "Windows user profile path"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "GitHub PAT token"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{20,}"), "GitHub fine-grained token"),
    (re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{30,}\b"), "Telegram Bot token"),
    (re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"), "Private key material"),
    (re.compile(r"\b[a-z0-9-]{4,}\.[a-z0-9-]{4,}\.workers\.dev\b", re.I), "Hardcoded personal Cloudflare Worker domain"),
)

ALLOWED_WORKER_EXAMPLES = frozenset({
    "my.workers.dev",
    "one.workers.dev",
    "two.workers.dev",
    "example.workers.dev",
})


def scan_repository() -> list[str]:
    violations: list[str] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(ROOT).parts):
            continue
        if path.suffix.lower() not in SCAN_EXTENSIONS:
            continue
        if path.resolve() == Path(__file__).resolve():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = path.relative_to(ROOT).as_posix()
        for rx, desc in FORBIDDEN_PATTERNS:
            for m in rx.finditer(text):
                token = m.group(0)
                if "workers.dev" in token.lower() and (
                    token.lower() in ALLOWED_WORKER_EXAMPLES or "test" in rel.lower()
                ):
                    continue
                line_no = text.count("\n", 0, m.start()) + 1
                violations.append(f"{rel}:{line_no}: {desc} ({token[:48]})")
    return violations


def main() -> int:
    errors: list[str] = []

    if not re.match(r"^\d+\.\d+\.\d+", __version__):
        errors.append(f"Invalid __version__: {__version__!r}")

    for engine in ("zapret2", "zapret1"):
        ok, msg = verify_sidecars(engine, ROOT / "assets" / "winws")
        if not ok:
            errors.append(f"Sidecar SHA-256 check failed ({engine}): {msg}")

    errors.extend(scan_repository())

    if errors:
        print("PRIVACY_GATE_FAILED:")
        for item in errors:
            print(f"  - {item}")
        return 1

    print(f"PRIVACY_GATE_OK (version={__version__}, sidecars=zapret2+zapret1 verified)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
