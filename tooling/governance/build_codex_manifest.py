from __future__ import annotations

import base64
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from types import ModuleType


def _load_codex_sys(anchor_file: Path) -> ModuleType:
    """Load sibling _codex_sys.py via O_NOFOLLOW without mutating sys.path."""
    parent = anchor_file.resolve().parent
    target = parent / "_codex_sys.py"
    dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    file_fd: int | None = None
    try:
        file_fd = os.open("_codex_sys.py", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            raise ImportError("_codex_sys.py must be a regular file")
        name = f"{__package__}._codex_sys" if __package__ else "_codex_sys"
        existing = sys.modules.get(name)
        if existing is not None and getattr(existing, "__file__", None) == str(target):
            return existing
        spec = importlib.util.spec_from_file_location(name, target)
        if spec is None or spec.loader is None:
            raise ImportError("Unable to load _codex_sys module spec")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(dir_fd)


_codex_sys = _load_codex_sys(Path(__file__))
_private_output = _codex_sys.load_sibling_module(
    Path(__file__),
    ("private_output.py",),
    f"{__package__}.private_output" if __package__ else "_private_output",
)

HUNK_HEADER = re.compile(rb"^@@ -[0-9]+(?:,[0-9]+)? \+([0-9]+)(?:,[0-9]+)? @@")
MAX_REVIEW_PAYLOAD_BYTES = 1_048_576


def _line_ranges(patch: bytes) -> list[list[int]]:
    """Extract sorted, disjoint, 1-based new-file line ranges touched by patch."""
    changed_lines: list[int] = []
    new_line: int | None = None
    for line in patch.splitlines():
        match = HUNK_HEADER.match(line)
        if match is not None:
            new_line = int(match.group(1))
            continue
        if line.startswith(b"diff --git "):
            new_line = None
            continue
        if new_line is None or line.startswith(b"\\ No newline at end of file"):
            continue
        if line.startswith(b"+"):
            if new_line > 0:
                changed_lines.append(new_line)
            new_line += 1
        elif not line.startswith(b"-"):
            new_line += 1
    merged: list[list[int]] = []
    for line in sorted(set(changed_lines)):
        if merged and line == merged[-1][1] + 1:
            merged[-1][1] = line
        else:
            merged.append([line, line])
    return merged


def _merge_ranges(ranges: list[list[int]], *extras: list[int]) -> list[list[int]]:
    """Return ranges plus extras as sorted, disjoint, adjacency-coalesced [start, end] pairs."""
    merged: list[list[int]] = []
    for start, end in sorted([*ranges, *extras]):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = [merged[-1][0], max(merged[-1][1], end)]
        else:
            merged.append([start, end])
    return merged


def _git(
    repository: Path,
    *args: str,
    max_bytes: int = MAX_REVIEW_PAYLOAD_BYTES,
) -> bytes:
    """Run bounded git command in repository with replacement objects disabled."""
    git_bin = _codex_sys.resolve_system_git()
    process = subprocess.Popen(
        [git_bin, "-C", str(repository), *args],
        env=_codex_sys.clean_git_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    if process.stdout is None:
        process.kill()
        raise ValueError("git output pipe unavailable")
    output = bytearray()
    try:
        while True:
            chunk = process.stdout.read(min(65_536, max_bytes + 1 - len(output)))
            if not chunk:
                break
            output.extend(chunk)
            if len(output) > max_bytes:
                process.kill()
                process.wait()
                raise ValueError("git output exceeds review payload bound")
        return_code = process.wait()
    finally:
        process.stdout.close()
    if return_code != 0:
        raise subprocess.CalledProcessError(return_code, process.args)
    return bytes(output)


def _read_regular_file_without_following(repository: Path, raw_path: bytes) -> bytes:
    """Read a repository-relative regular file via O_NOFOLLOW dir_fd traversal."""
    components = raw_path.split(b"/")
    if not components or any(component in {b"", b".", b".."} for component in components):
        raise ValueError("pre-review path is not repository-relative")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    descriptors: list[int] = []
    file_descriptor: int | None = None
    try:
        descriptor = os.open(repository, directory_flags)
        descriptors.append(descriptor)
        for component in components[:-1]:
            descriptor = os.open(component, directory_flags, dir_fd=descriptor)
            descriptors.append(descriptor)
        file_descriptor = os.open(components[-1], file_flags, dir_fd=descriptor)
        file_status = os.fstat(file_descriptor)
        if not stat.S_ISREG(file_status.st_mode):
            raise ValueError("pre-review path is not a regular file")
        if file_status.st_size > MAX_REVIEW_PAYLOAD_BYTES:
            raise ValueError("pre-review file exceeds payload bound")
        chunks: list[bytes] = []
        while chunk := os.read(file_descriptor, 1024 * 1024):
            chunks.append(chunk)
        return b"".join(chunks)
    except FileNotFoundError:
        return b"<deleted>"
    except OSError as error:
        raise ValueError("pre-review path is not a regular file") from error
    finally:
        if file_descriptor is not None:
            os.close(file_descriptor)
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def _build_post_manifest(
    repository: Path,
    base_sha: str,
    head_sha: str,
    aggregate_digest: str,
) -> tuple[dict[str, object], bytes]:
    """Build manifest entries and unified diff payload for post-commit mode."""
    changed = _git(
        repository, "diff", "--name-only", "--no-renames", "-z", f"{base_sha}..{head_sha}"
    ).split(b"\0")
    paths = sorted(set(changed) - {b""})
    entries: list[dict[str, object]] = []
    for raw_path in paths:
        path = raw_path.decode("utf-8", "surrogateescape")
        patch = _git(
            repository,
            "--literal-pathspecs",
            "diff",
            "--binary",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            f"{base_sha}..{head_sha}",
            "--",
            path,
        )
        entries.append(
            {
                "path": path,
                "diff_sha256": _codex_sys.sha256_bytes(patch),
                "line_ranges": _line_ranges(patch),
            }
        )
    payload = _git(
        repository,
        "diff",
        "--binary",
        "--no-ext-diff",
        "--no-textconv",
        f"{base_sha}..{head_sha}",
    )
    if _codex_sys.sha256_bytes(payload) != aggregate_digest:
        raise ValueError("aggregate digest mismatch")
    return {"diff_sha256": aggregate_digest, "paths": entries}, payload


def _encode_pre_content(content: bytes) -> tuple[bytes, bytes]:
    """Encode content as UTF-8 when NUL-free and valid UTF-8, otherwise BASE64."""
    try:
        rendered = content.decode("utf-8").encode("utf-8")
        if b"\0" in rendered:
            raise UnicodeError
        return rendered, b"UTF8"
    except UnicodeError:
        return base64.b64encode(content), b"BASE64"


def _read_tracked_pre_content(
    repository: Path,
    raw_path: bytes,
    path: str,
    untracked_paths: set[bytes],
) -> tuple[bytes, list[list[int]], bytes | None]:
    """Return (rendered content, patch line_ranges, worktree content if also untracked).

    Worktree state is read once without following symlinks; patch line_ranges are
    extracted strictly from the git patches so untracked text cannot leak into ranges.
    """
    worktree_content = _read_regular_file_without_following(repository, raw_path)
    index_patch = _git(
        repository, "--literal-pathspecs", "diff", "--cached",
        "--binary", "--no-renames", "--no-ext-diff", "--no-textconv", "HEAD", "--", path,
    )
    worktree_patch = _git(
        repository, "--literal-pathspecs", "diff",
        "--binary", "--no-renames", "--no-ext-diff", "--no-textconv", "--", path,
    )
    patch_ranges = _merge_ranges(_line_ranges(index_patch), *_line_ranges(worktree_patch))
    content = (
        b"--- BEGIN INDEX PATCH ---\n" + index_patch + b"--- END INDEX PATCH ---\n"
        + b"--- BEGIN WORKTREE PATCH ---\n" + worktree_patch + b"--- END WORKTREE PATCH ---\n"
    )
    untracked_content: bytes | None = None
    if raw_path in untracked_paths:
        untracked_content = worktree_content
        content += (
            b"--- BEGIN UNTRACKED CONTENT ---\n"
            + untracked_content
            + b"\n--- END UNTRACKED CONTENT ---\n"
        )
    return content, patch_ranges, untracked_content


def _build_pre_entry(
    repository: Path,
    raw_path: bytes,
    changed_tracked: set[bytes],
    untracked_paths: set[bytes],
) -> tuple[dict[str, object], list[bytes]]:
    """Build one pre-review manifest entry and its rendered payload segments."""
    path = raw_path.decode("utf-8", "surrogateescape")
    if raw_path in changed_tracked:
        content, ranges, untracked_content = _read_tracked_pre_content(
            repository, raw_path, path, untracked_paths
        )
        content_kind = b"TRACKED CHANGE"
    else:
        content = _read_regular_file_without_following(repository, raw_path)
        untracked_content = content
        content_kind = b"FILE"
        ranges = []
    if untracked_content is not None:
        untracked_line_count = len(untracked_content.splitlines())
        if untracked_line_count > 0:
            ranges = _merge_ranges(ranges, [1, untracked_line_count])
    entry: dict[str, object] = {
        "path": path,
        "diff_sha256": _codex_sys.sha256_bytes(content),
        "line_ranges": ranges,
    }
    rendered_content, encoding_label = _encode_pre_content(content)
    header = (
        b"\n--- BEGIN PRE " + content_kind + b" "
        + json.dumps(path).encode("ascii") + b" ENCODING=" + encoding_label + b" ---\n"
    )
    footer = b"\n--- END PRE " + content_kind + b" ---\n"
    return entry, [header, rendered_content, footer]


def _build_pre_manifest(repository: Path) -> tuple[dict[str, object], bytes]:
    """Build manifest entries and rendered payload for pre-commit working-tree changes."""
    unstaged = _git(
        repository, "diff", "--name-only", "--no-renames", "--no-ext-diff", "--no-textconv", "-z", "HEAD"
    ).split(b"\0")
    staged = _git(
        repository,
        "diff", "--cached", "--name-only", "--no-renames", "--no-ext-diff", "--no-textconv", "-z", "HEAD",
    ).split(b"\0")
    untracked = _git(repository, "ls-files", "--others", "--exclude-standard", "-z").split(b"\0")
    changed_tracked = set(unstaged + staged) - {b""}
    untracked_paths = set(untracked) - {b""}
    entries: list[dict[str, object]] = []
    payload_parts: list[bytes] = []
    payload_size = 0
    for raw_path in sorted(changed_tracked | untracked_paths):
        entry, parts = _build_pre_entry(repository, raw_path, changed_tracked, untracked_paths)
        entries.append(entry)
        payload_parts.extend(parts)
        payload_size += sum(len(part) for part in parts)
        if payload_size > MAX_REVIEW_PAYLOAD_BYTES:
            raise ValueError("pre-review payload exceeds bound")
    aggregate_digest = _codex_sys.sha256_bytes(
        json.dumps(entries, ensure_ascii=True, sort_keys=True).encode("utf-8")
    )
    return {"diff_sha256": aggregate_digest, "paths": entries}, b"".join(payload_parts)


def build_manifest(
    repository: Path,
    mode: str,
    base_sha: str,
    head_sha: str,
    aggregate_digest: str,
) -> tuple[dict[str, object], bytes]:
    """Build a bounded review manifest and payload for post or pre mode."""
    if mode == "post":
        manifest, payload = _build_post_manifest(repository, base_sha, head_sha, aggregate_digest)
    elif mode == "pre":
        manifest, payload = _build_pre_manifest(repository)
    else:
        raise ValueError(f"unsupported mode: {mode}")
    if len(payload) > MAX_REVIEW_PAYLOAD_BYTES:
        raise ValueError("review payload exceeds bound")
    return manifest, payload


def main() -> int:
    """CLI entrypoint for building the Codex review manifest and bounded payload."""
    if len(sys.argv) != 8:
        print(
            "usage: build_codex_manifest.py <repo> <mode> <base> <head> "
            "<digest> <manifest> <payload>",
            file=sys.stderr,
        )
        return 2
    repository, mode, base_sha, head_sha, aggregate_digest, output, payload_output = sys.argv[1:]
    try:
        manifest, payload = build_manifest(
            Path(repository), mode, base_sha, head_sha, aggregate_digest
        )
        _private_output.write_private_bytes(
            Path(output),
            (json.dumps(manifest, ensure_ascii=True, indent=2) + "\n").encode("utf-8"),
            private_parent=False,
        )
        _private_output.write_private_bytes(
            Path(payload_output), payload, private_parent=False
        )
    except (OSError, subprocess.CalledProcessError, ValueError):
        print("MANIFEST_BUILD_INVALID", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
