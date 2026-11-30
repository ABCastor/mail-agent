"""Check tracked paths and UTF-8 text for local home directories and non-example addresses."""
import os
from pathlib import Path
import re
import subprocess
import sys

EMAIL = re.compile(r"[\w.%+=-]+@([\w-]+(?:\.[\w-]+)+)", re.I)
HOME = re.compile(r"""(?<![\w./-])(?:/(?:Users|home)/[^/\s'"]+|[A-Z]:[\\/]Users[\\/][^\\/\s'"]+)""", re.I)


def unsafe(text):
    if HOME.search(text):
        return True
    for match in EMAIL.finditer(text):
        domain = match[1].lower()
        if not (domain.endswith((".test", ".example", ".invalid"))
                or domain in {"example.com", "example.net", "example.org"}):
            return True
    return False


def main():
    failures = []
    for item in subprocess.check_output(["git", "ls-files", "-z"]).split(b"\0"):
        if not item:
            continue
        path = Path(os.fsdecode(item))
        if unsafe(str(path)):
            failures.append("disallowed path")
        for number, line in enumerate(path.read_bytes().splitlines(), start=1):
            if unsafe(line.decode("utf-8", "replace")):
                failures.append(f"{path}:{number}")
    if failures:
        print("Non-example address or home path at:", *failures, sep="\n", file=sys.stderr)
        return 1
    print("No personal addresses or home paths found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
