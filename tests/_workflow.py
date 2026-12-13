"""Read one indented block from the repository's line-oriented workflow contracts."""

from textwrap import dedent


def workflow_block(text: str, header: str) -> str:
    lines = text.splitlines()
    start = lines.index(header) + 1
    indent = len(header) - len(header.lstrip())
    block = []
    for line in lines[start:]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        block.append(line)
    return dedent("\n".join(block))
