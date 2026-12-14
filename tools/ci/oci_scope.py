"""Report whether the OCI suite must run for the checked-out PR merge commit."""

import argparse
import subprocess


def requires_oci(path: bytes) -> bool:
    if path in (b"README.md", b"GLOSSARY.md"):
        return False
    if path.startswith(b"docs/bpmn/") and path.endswith((b".bpmn", b".pdf")):
        return False
    return not (
        path.startswith(b"docs/")
        and path.endswith(b".md")
        and not path.startswith(b"docs/adr/")
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", help="expected first parent of the PR test merge commit")
    args = parser.parse_args()
    parent = subprocess.check_output(["git", "rev-parse", "HEAD^1"], text=True).strip()
    if args.base != parent:
        parser.error("the expected base does not match the first parent of HEAD")
    # Classify both old and new paths of moves, with no filename quoting or truncation.
    changed = subprocess.check_output(
        ["git", "diff", "--name-only", "--no-renames", "--no-ext-diff", "-z", parent, "HEAD", "--"]
    )
    required = any(requires_oci(path) for path in changed.split(b"\0") if path)
    print("true" if required else "false")


if __name__ == "__main__":
    main()
