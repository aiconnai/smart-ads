"""NON-PRODUCTION. Read an authenticated CI archive in memory without extracting files."""
import io
import re
import zipfile



def _require(condition: bool) -> None:
    if not condition:
        raise ValueError("invalid release archive")


def read_release_summary(archive: bytes, wheel: bytes) -> bytes:
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        summaries = [m for m in bundle.infolist() if m.filename == "etapa11_oci_summary.json"]
        _require(len(summaries) == 1 and summaries[0].file_size <= 1024 * 1024)
        summary = bundle.read(summaries[0])
        members = [m for m in bundle.infolist() if m.filename.endswith(".whl")]
        _require(len(members) == 1 and re.fullmatch(r"wheel/[\w.+-]+\.whl", members[0].filename) is not None)
        _require(members[0].file_size == len(wheel))
        with bundle.open(members[0]) as stream:
            _require(stream.read(len(wheel) + 1) == wheel)
        return summary


def read_acceptance(archive: bytes) -> bytes:
    """Require the single, bounded CI receipt before comparing the detached copy."""
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        member, = bundle.infolist()
        _require(member.orig_filename == "acceptance.json" and member.file_size <= 16384)
        return bundle.read(member)
