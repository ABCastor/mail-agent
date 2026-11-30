"""Static production-source and dependency guard for forbidden transports and deletion paths."""

from __future__ import annotations

import ast
import tomllib
from pathlib import Path


def _word(*numbers: int) -> str:
    return "".join(chr(number) for number in numbers)


FORBIDDEN_SOURCE = (
    _word(115, 109, 116, 112),
    _word(115, 109, 116, 112, 108, 105, 98),
    _word(97, 105, 111, 115, 109, 116, 112),
    _word(109, 97, 105, 108, 46, 103, 111, 111, 103, 108, 101, 46, 99, 111, 109),
    _word(112, 101, 114, 109, 97, 110, 101, 110, 116, 68, 101, 108, 101, 116, 101),
    _word(101, 120, 112, 117, 110, 103, 101),
    _word(101, 109, 112, 116, 121, 45, 116, 114, 97, 115, 104),
)

DENIED_DEPENDENCIES = (
    FORBIDDEN_SOURCE[1],
    FORBIDDEN_SOURCE[2],
    _word(105, 109, 97, 112, 102, 108, 111, 119),
    _word(110, 111, 100, 101, 109, 97, 105, 108, 101, 114),
    _word(115, 101, 110, 100, 103, 114, 105, 100),
)

FORBIDDEN_PORTS = (_word(50, 53), _word(52, 54, 53), _word(53, 56, 55))


def _production_files(root: Path) -> list[Path]:
    files = sorted((root / "mail_agent").rglob("*.py"))
    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        files.append(pyproject)
    deploy = root / "deploy"
    if deploy.exists():
        files.extend(path for path in sorted(deploy.rglob("*")) if path.is_file())
    return files


def _uses_forbidden_socket_port(path: Path, content: str) -> bool:
    if path.suffix != ".py":
        return any(f":{port}" in content or f"port={port}" in content for port in FORBIDDEN_PORTS)
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return False
    forbidden = {int(port) for port in FORBIDDEN_PORTS}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        if name not in {"connect", "create_connection"}:
            continue
        if any(isinstance(value, ast.Constant) and value.value in forbidden for value in ast.walk(node)):
            return True
    return False


def scan(root: Path) -> list[str]:
    violations: list[str] = []
    for path in _production_files(root):
        if path.name == "policy_scan.py":
            continue
        content = path.read_text(encoding="utf-8").lower()
        if any(term.lower() in content for term in FORBIDDEN_SOURCE):
            violations.append(f"{path.relative_to(root)} contains a forbidden capability")
        if path.name != "egress.nft" and _uses_forbidden_socket_port(path, content):
            violations.append(f"{path.relative_to(root)} contains a forbidden egress port")
    lock_path = root / "uv.lock"
    if not lock_path.exists():
        violations.append("uv.lock is required")
    else:
        lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
        names = {
            str(item.get("name", "")).lower()
            for item in lock.get("package", [])
            if isinstance(item, dict)
        }
        for name in sorted(names & set(DENIED_DEPENDENCIES)):
            violations.append(f"uv.lock contains denied package {name}")
    return violations


def main() -> int:
    """Command entry: scan this repository; non-zero exit on any forbidden transport or deletion path."""
    import sys
    findings = scan(Path.cwd())
    for finding in findings:
        print(finding)
    print("policy scan passed" if not findings else f"policy scan FAILED: {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
