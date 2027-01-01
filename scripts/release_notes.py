"""Extract formatted Russian release notes for a version from CHANGELOG.md + SHA256SUMS.txt."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def extract_version_section(changelog_text: str, version: str) -> str:
    ver = version.strip().lstrip("vV")
    pattern = re.compile(
        rf"^##\s+\[{re.escape(ver)}\][^\n]*\n(.*?)(?=^##\s+\[|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    m = pattern.search(changelog_text)
    if not m:
        return ""
    return m.group(1).strip()


def build_release_notes(version: str, exe_path: Path, sha_path: Path) -> str:
    ver = version.strip().lstrip("vV")
    changelog_path = ROOT / "CHANGELOG.md"
    section = ""
    if changelog_path.exists():
        section = extract_version_section(changelog_path.read_text(encoding="utf-8"), ver)

    size_mb = exe_path.stat().st_size / (1024 * 1024) if exe_path.exists() else 0.0
    bloodcore_exe = exe_path.parent / "freetg-bloodcore-windows-x86_64.exe"
    bloodcore_mb = bloodcore_exe.stat().st_size / (1024 * 1024) if bloodcore_exe.exists() else 0.0
    sha_lines: list[str] = []
    if sha_path.exists():
        sha_lines = [
            line.strip()
            for line in sha_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            if line.strip()
        ]

    parts = [f"## Что нового в FreeTG v{ver}"]
    if section:
        parts.append(section)
    else:
        parts.append(f"См. подробности в [CHANGELOG.md](https://github.com/br1ckzzz/freetg/blob/main/CHANGELOG.md).")

    file_lines = ["---", "", "### Файлы и контрольные суммы"]
    if size_mb > 0:
        file_lines.append(
            f"- **Windows (standalone GUI + встроенный BloodCore):** `FreeTG.exe` (~{size_mb:.1f} МБ, автосборка GitHub Actions)"
        )
    else:
        file_lines.append("- **Windows (standalone GUI + встроенный BloodCore):** `FreeTG.exe` (автосборка GitHub Actions)")
    if bloodcore_mb > 0:
        file_lines.append(
            f"- **Windows (отдельный CLI-движок BloodCore):** `freetg-bloodcore-windows-x86_64.exe` (~{bloodcore_mb:.1f} МБ)"
        )
    if sha_lines:
        file_lines.extend([
            "- **SHA-256:**",
            "```text",
            *sha_lines,
            "```",
        ])
    file_lines.extend([
        "",
        "Полный список изменений: [CHANGELOG.md](https://github.com/br1ckzzz/freetg/blob/main/CHANGELOG.md) · "
        "Канал проекта: [t.me/lunemi_dns](https://t.me/lunemi_dns)",
    ])
    parts.append("\n".join(file_lines))
    return "\n\n".join(parts) + "\n"


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: release_notes.py <version> [out_path]", file=sys.stderr)
        return 1
    version = sys.argv[1]
    out_path = Path(sys.argv[2]) if len(sys.argv) >= 3 else ROOT / "dist" / "RELEASE_NOTES.md"
    notes = build_release_notes(version, ROOT / "dist" / "FreeTG.exe", ROOT / "dist" / "SHA256SUMS.txt")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(notes, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
