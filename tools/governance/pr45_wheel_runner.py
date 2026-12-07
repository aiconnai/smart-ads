"""Isolated `--wheel` runner, AST-safe worker host, and atomic JCS I/O for PR 4 / PR 5."""
from __future__ import annotations

from collections.abc import Mapping
import hashlib
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
from types import MappingProxyType
from typing import Any, Final

from tools.governance import gov1_wheel
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.pr45_worker_core import WORKER_CORE_SOURCE

PR45_CLI_P1_DOMAIN_PREFIXES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "smart_ads/clock_attestation/v1": "SMART-ADS:CLOCK:V1\n",
        "smart_ads/private_registry_snapshot/v1": "SMART-ADS:PRIVATE-REGISTRY:V1\n",
        "smart_ads/capability_revalidation_transition/v1": "SMART-ADS:CAPABILITY-REVALIDATION:V1\n",
        "smart_ads/capability_invalidation_transition/v1": "SMART-ADS:CAPABILITY-INVALIDATION:V1\n",
        "smart_ads/ibvi_ads_delegation_context/v1": "SMART-ADS:IBVI-ADS-DELEGATION-CONTEXT:V1\n",
        "smart_ads/admitted_collection/v1": "SMART-ADS:ADMITTED-COLLECTION:V1\n",
        "smart_ads/pipeboard_phase1_contract/v1": "SMART-ADS:PIPEBOARD-PHASE1:V1\n",
        "smart_ads/collection_result/v1": "SMART-ADS:COLLECTION-RESULT:V1\n",
        "smart_ads/git_artifact_provenance/v1": "SMART-ADS:GIT-ARTIFACT:V1\n",
        "smart_ads/base_metric_definition/v1": "SMART-ADS:BASE-METRIC-DEFINITION:V1\n",
        "smart_ads/expected_resource_inventory/v1": "SMART-ADS:EXPECTED-RESOURCE-INVENTORY:V1\n",
        "smart_ads/live_certification_transition/v1": "SMART-ADS:LIVE-CERT-TRANSITION:V1\n",
        "smart_ads/live_certification_certificate/v1": "SMART-ADS:LIVE-CERTIFICATE:V1\n",
        "smart_ads/live_certification_head/v1": "SMART-ADS:LIVE-CERTIFICATION-HEAD:V1\n",
        "smart_ads/gate3_selection_receipt/v1": "SMART-ADS:GATE3-RECEIPT:V1\n",
        "smart_ads/smart_ads_live_read_activation_receipt/v1": "SMART-ADS:LIVE-READ-ACTIVATION:V1\n",
        "smart_ads/legacy_step2_implementation_evidence/v1": "SMART-ADS:LEGACY-STEP2-EVIDENCE:V1\n",
        "smart_ads/authorization_receipt/v1": "SMART-ADS:AUTH-RECEIPT:V1\n",
        "smart_ads/authorization_reservation_record/v1": "SMART-ADS:AUTH-RESERVATION:V1\n",
        "smart_ads/execution_receipt/v1": "SMART-ADS:EXEC-RECEIPT:V1\n",
        "smart_ads/authorization_consumption_record/v1": "SMART-ADS:AUTH-CONSUMPTION:V1\n",
        "smart_ads/effect_proof/v1": "SMART-ADS:EFFECT-PROOF:V1\n",
        "smart_ads/sealed_sandbox_profile/v1": "SMART-ADS:SANDBOX:V1\n",
        "smart_ads/negative_security_test_report/v1": "SMART-ADS:NEGATIVE-SECURITY:V1\n",
        "smart_ads/certification_7a_record/v1": "SMART-ADS:CERTIFICATION-7A:V1\n",
        "smart_ads/wheel_build_provenance/v1": "SMART-ADS:WHEEL-BUILD:V1\n",
        "smart_ads/wheel_boundary_report/v1": "SMART-ADS:WHEEL-BOUNDARY:V1\n",
        "smart_ads/mcp_rejection_matrix_report/v1": "SMART-ADS:MCP-REJECTION:V1\n",
        "smart_ads/gov1_convergence_record/v1": "SMART-ADS:GOV1-CONVERGENCE:V1\n",
        "smart_ads/native_request_projection/v1": "SMART-ADS:NATIVE-REQUEST:V1\n",
        "smart_ads/tolerance_profile/v1": "SMART-ADS:TOLERANCE:V1\n",
        "smart_ads/certification_7b_record/v1": "SMART-ADS:CERTIFICATION-7B:V1\n",
        "smart_ads/formula_bundle/v1": "SMART-ADS:FORMULA-BUNDLE:V1\n",
        "smart_ads/analysis_policy/v1": "SMART-ADS:ANALYSIS-POLICY:V1\n",
        "smart_ads/analysis_result_schema/v1": "SMART-ADS:ANALYSIS-RESULT-SCHEMA:V1\n",
        "smart_ads/analysis_result/v1": "SMART-ADS:ANALYSIS-RESULT:V1\n",
        "smart_ads/analysis_execution/v1": "SMART-ADS:ANALYSIS-EXECUTION:V1\n",
        "smart_ads/finding/v1": "SMART-ADS:FINDING:V1\n",
        "smart_ads/certification_record/v1": "SMART-ADS:CERTIFICATION:V1\n",
        "smart_ads/sanitized_candidate_fact_set/v1": "SMART-ADS:SANITIZED-CANDIDATES:V1\n",
        "smart_ads/curation_execution/v1": "SMART-ADS:CURATION:V1\n",
        "smart_ads/generation_manifest/v1": "SMART-ADS:GENERATION:V1\n",
        "smart_ads/dataset_catalog_genesis_record/v1": "SMART-ADS:DATASET-CATALOG-GENESIS:V1\n",
        "smart_ads/dataset_catalog_genesis_consumption_record/v1": "SMART-ADS:DATASET-CATALOG-GENESIS-CONSUMPTION:V1\n",
        "smart_ads/dataset_catalog/v1": "SMART-ADS:DATASET-CATALOG:V1\n",
        "smart_ads/dataset_catalog_cut_receipt/v1": "SMART-ADS:DATASET-CATALOG-CUT:V1\n",
        "smart_ads/dataset_snapshot/v1": "SMART-ADS:DATASET-SNAPSHOT:V1\n",
        "smart_ads/analysis_replay_input_bundle/v1": "SMART-ADS:ANALYSIS-REPLAY-BUNDLE:V1\n",
        "smart_ads/report_execution/v1": "SMART-ADS:REPORT-EXECUTION:V1\n",
        "smart_ads/retention_root/v1": "SMART-ADS:RETENTION-ROOT:V1\n",
        "smart_ads/retention_root_set_head/v1": "SMART-ADS:RETENTION-ROOT-SET:V1\n",
        "smart_ads/retention_root_set_cas_receipt/v1": "SMART-ADS:RETENTION-ROOT-CAS:V1\n",
        "smart_ads/retention_release_result/v1": "SMART-ADS:RETENTION-RELEASE-RESULT:V1\n",
        "smart_ads/retention_release_proof/v1": "SMART-ADS:RETENTION-RELEASE:V1\n",
        "smart_ads/retention_root_admission_result/v1": "SMART-ADS:RETENTION-ADMISSION-RESULT:V1\n",
        "smart_ads/retention_root_admission_proof/v1": "SMART-ADS:RETENTION-ADMISSION:V1\n",
        "smart_ads/operational_read_evidence/v1": "SMART-ADS:OPERATIONAL-READ-EVIDENCE:V1\n",
        "smart_ads/legacy_seam_release/v1": "SMART-ADS:LEGACY-SEAM-RELEASE:V1\n",
        "smart_ads/legacy_seam_contract/v1": "SMART-ADS:LEGACY-SEAM-CONTRACT:V1\n",
        "smart_ads/seam_parity_record/v1": "SMART-ADS:SEAM-PARITY:V1\n",
        "smart_ads/ibvi_ads_delegation_contract/v1": "SMART-ADS:IBVI-ADS-DELEGATION-CONTRACT:V1\n",
        "smart_ads/consumer_feature_flag_contract/v1": "SMART-ADS:CONSUMER-FEATURE-FLAG:V1\n",
        "smart_ads/consumer_deployment_readback/v1": "SMART-ADS:CONSUMER-DEPLOYMENT-READBACK:V1\n",
        "smart_ads/migration_run_context/v1": "SMART-ADS:RUN-CONTEXT:V1\n",
        "smart_ads/protected_merge_evidence/v1": "SMART-ADS:PROTECTED-MERGE:V1\n",
        "smart_ads/decomposition_manifest/v1": "SMART-ADS:DECOMPOSITION:V1\n",
        "smart_ads/decomposition_manifest_head/v1": "SMART-ADS:DECOMPOSITION-HEAD:V1\n",
        "smart_ads/deployment_config_execution_result/v1": "SMART-ADS:DEPLOYMENT-RESULT:V1\n",
        "smart_ads/gate2_authority_policy/v1": "SMART-ADS:GATE2-AUTHORITY-POLICY:V1\n",
        "smart_ads/gate2_approval_receipt/v1": "SMART-ADS:GATE2-RECEIPT:V1\n",
        "smart_ads/gate3_freshness_profile/v1": "SMART-ADS:GATE3-FRESHNESS:V1\n",
        "smart_ads/gate3_evidence_packet/v1": "SMART-ADS:GATE3-EVIDENCE:V1\n",
        "smart_ads/reservation_reconciliation_record/v1": "SMART-ADS:RESERVATION-RECONCILIATION:V1\n",
        "smart_ads/decomposition_fork_adjudication/v1": "SMART-ADS:DECOMPOSITION-FORK:V1\n",
        "smart_ads/business_calendar/v1": "SMART-ADS:BUSINESS-CALENDAR:V1\n",
        "smart_ads/acceptance_profile/v1": "SMART-ADS:ACCEPTANCE-PROFILE:V1\n",
        "smart_ads/daily_acceptance_token/v1": "SMART-ADS:DAILY-ACCEPTANCE:V1\n",
        "smart_ads/weekly_acceptance_token/v1": "SMART-ADS:WEEKLY-ACCEPTANCE:V1\n",
        "smart_ads/shadow_mode_activation_result/v1": "SMART-ADS:SHADOW-ACTIVATION-RESULT:V1\n",
        "smart_ads/operational_read_proof_set/v1": "SMART-ADS:OPERATIONAL-READ-PROOF-SET:V1\n",
        "smart_ads/shadow_acceptance_record/v1": "SMART-ADS:SHADOW-ACCEPTANCE:V1\n",
        "smart_ads/rollback_prestate_record/v1": "SMART-ADS:ROLLBACK-PRESTATE:V1\n",
        "smart_ads/rollback_test_protocol/v1": "SMART-ADS:ROLLBACK-PROTOCOL:V1\n",
        "smart_ads/rollback_toggle_event/v1": "SMART-ADS:ROLLBACK-TOGGLE:V1\n",
        "smart_ads/feature_flag_ack_record/v1": "SMART-ADS:ROLLBACK-FLAG-ACK:V1\n",
        "smart_ads/rollback_drain_record/v1": "SMART-ADS:ROLLBACK-DRAIN:V1\n",
        "smart_ads/feature_flag_readback_record/v1": "SMART-ADS:ROLLBACK-FLAG-READBACK:V1\n",
        "smart_ads/rollback_query_log/v1": "SMART-ADS:ROLLBACK-QUERY-LOG:V1\n",
        "smart_ads/rollback_toggle_result/v1": "SMART-ADS:ROLLBACK-TOGGLE-RESULT:V1\n",
        "smart_ads/rollback_test_receipt/v1": "SMART-ADS:ROLLBACK-RECEIPT:V1\n",
        "smart_ads/delivery_mode_decision_receipt/v1": "SMART-ADS:DELIVERY-MODE:V1\n",
        "smart_ads/workload_identity_execution_result/v1": "SMART-ADS:WORKLOAD-IDENTITY-RESULT:V1\n",
        "smart_ads/migration_manifest/v1": "SMART-ADS:MIGRATION-MANIFEST:V1\n",
        "smart_ads/manifest_validation_record/v1": "SMART-ADS:MANIFEST-VALIDATION:V1\n",
        "smart_ads/readiness_attestation_payload/v1": "SMART-ADS:READINESS-PAYLOAD:V1\n",
        "smart_ads/readiness_attestation/v1": "SMART-ADS:READINESS-ATTESTATION:V1\n",
        "smart_ads/gate4_freshness_profile/v1": "SMART-ADS:GATE4-FRESHNESS:V1\n",
        "smart_ads/gate4_verification_record/v1": "SMART-ADS:GATE4-VERIFICATION:V1\n",
        "smart_ads/cutover_execution_result/v1": "SMART-ADS:CUTOVER-RESULT:V1\n",
        "smart_ads/stabilization_hour_bucket/v1": "SMART-ADS:STABILIZATION-HOUR:V1\n",
        "smart_ads/stabilization_period_completion_record/v1": "SMART-ADS:STABILIZATION-COMPLETION:V1\n",
        "smart_ads/incident_rollback_result/v1": "SMART-ADS:INCIDENT-ROLLBACK-RESULT:V1\n",
        "smart_ads/incident_rollback_receipt/v1": "SMART-ADS:INCIDENT-ROLLBACK-RECEIPT:V1\n",
        "smart_ads/legacy_deployment_state_snapshot/v1": "SMART-ADS:LEGACY-DEPLOYMENT-STATE:V1\n",
        "smart_ads/legacy_surface_enumeration_contract/v1": "SMART-ADS:LEGACY-SURFACE-ENUMERATION:V1\n",
        "smart_ads/legacy_deployment_readback/v1": "SMART-ADS:LEGACY-DEPLOYMENT-READBACK:V1\n",
        "smart_ads/legacy_read_endpoint_inventory/v1": "SMART-ADS:LEGACY-READ-ENDPOINT-INVENTORY:V1\n",
        "smart_ads/retirement_execution_result/v1": "SMART-ADS:RETIREMENT-RESULT:V1\n",
        "smart_ads/retirement_hour_bucket/v1": "SMART-ADS:RETIREMENT-HOUR:V1\n",
        "smart_ads/retirement_verification_record/v1": "SMART-ADS:RETIREMENT-VERIFICATION:V1\n",
        "smart_ads/migration_completion_record/v1": "SMART-ADS:MIGRATION-COMPLETION:V1\n",
    }
)

_MACOS_SYSTEM_SYMLINKS: Final[frozenset[Path]] = frozenset(
    {Path("/var"), Path("/tmp"), Path("/etc")}
)
_DEFAULT_CORE_ENTRY: Final[str] = (
    "\n\nif __name__ == '__main__':\n"
    "    raise SystemExit(_run_worker_main(_CORE_ACTION_HANDLERS))\n"
)


def normalize_worker_timeout(raw: object) -> int:
    """Validate and normalize `--worker-timeout` in `[5, 300]` (default `60`)."""
    if raw is None:
        return 60
    if type(raw) is not int or not (5 <= raw <= 300):
        raise ValueError("worker_timeout: expected integer in [5, 300]")
    return raw


def normalize_duckdb_timeout(raw: object) -> int:
    """Validate and normalize `--duckdb-timeout` in `[1, 300]` (default `30`)."""
    if raw is None:
        return 30
    if type(raw) is not int or not (1 <= raw <= 300):
        raise ValueError("duckdb_timeout: expected integer in [1, 300]")
    return raw


def _coerce_path_input(raw_path: str | Path, *, label: str) -> Path:
    if isinstance(raw_path, Path):
        raw_str = str(raw_path)
    elif type(raw_path) is str:
        raw_str = raw_path
    else:
        raise ValueError(f"{label}: expected str or Path, got {type(raw_path).__name__}")
    if not raw_str.strip() or raw_str != raw_str.strip() or "\x00" in raw_str:
        raise ValueError(f"{label}: expected non-empty stripped path without NUL")
    return Path(raw_str)


def _check_non_symlink_ancestors(path: Path, *, label: str) -> None:
    raw_ancs: list[Path] = []
    cur = Path("/") if path.is_absolute() else Path.cwd()
    for part in path.parts:
        if part not in ("/", ""):
            cur = cur / part
            if part != "..":
                raw_ancs.append(cur)
    abs_path = Path(os.path.abspath(str(path)))
    for anc in (*raw_ancs, abs_path, *abs_path.parents):
        if anc == Path("/") or (sys.platform == "darwin" and anc in _MACOS_SYSTEM_SYMLINKS):
            continue
        try:
            st = os.lstat(anc)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError(f"{label}: stat failed on {anc}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: symlink path forbidden: {anc}")


def validate_regular_non_symlink_path(
    raw_path: str | Path, *, expect_dir: bool, label: str
) -> Path:
    """Validate an existing non-symlink directory or regular file path."""
    path = _coerce_path_input(raw_path, label=label)
    _check_non_symlink_ancestors(path, label=label)
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise ValueError(f"{label}: path does not exist: {path}") from exc
    except OSError as exc:
        raise ValueError(f"{label}: stat failed on {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label}: symlink path forbidden: {path}")
    if expect_dir:
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"{label}: expected directory at {path}")
    elif not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label}: expected regular file at {path}")
    return path.resolve()


def _read_regular_nofollow_bytes(path: Path, *, label: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"{label}: failed to open {path}: {exc}") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"{label}: non-regular file at {path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _write_private_file(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)


def _ensure_private_dirs(root: Path, target_dir: Path) -> None:
    rel_parts = target_dir.relative_to(root).parts
    cur = root
    for part in rel_parts:
        cur = cur / part
        if not cur.exists():
            cur.mkdir(mode=0o700, exist_ok=True)
        os.chmod(cur, 0o700)


def validate_and_extract_wheel_packages(wheel_path: Path, dest_dir: Path) -> None:
    """Validate PEP 427 wheel boundary and extract only `smart_ads/` into `dest_dir`."""
    checked_wheel = validate_regular_non_symlink_path(
        wheel_path, expect_dir=False, label="wheel"
    )
    if checked_wheel.name != gov1_wheel.EXPECTED_WHEEL_FILENAME:
        raise ValueError(
            f"wheel: expected filename {gov1_wheel.EXPECTED_WHEEL_FILENAME!r}, "
            f"got {checked_wheel.name!r}"
        )
    gov1_wheel._verify_cpython_312_runtime()
    wheel_bytes = _read_regular_nofollow_bytes(checked_wheel, label="wheel")
    members, _, _, _ = gov1_wheel._read_and_validate_wheel_archive(wheel_bytes)
    dest_root = validate_regular_non_symlink_path(
        dest_dir, expect_dir=True, label="dest_dir"
    )
    for rel_path, raw_bytes in sorted(members.items()):
        if not rel_path.startswith("smart_ads/"):
            continue
        target = (dest_root / rel_path).resolve()
        if not target.is_relative_to(dest_root):
            raise ValueError(f"wheel extraction escaped dest_dir: {rel_path!r}")
        _ensure_private_dirs(dest_root, target.parent)
        _write_private_file(target, raw_bytes)


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=2.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        pass


def _close_proc_pipes(proc: subprocess.Popen[bytes]) -> None:
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _resolve_subprocess_timeout(worker_timeout: int) -> float:
    return float(normalize_worker_timeout(worker_timeout))


def _exec_worker_subprocess(
    cmd: list[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    stdin_bytes: bytes,
    timeout_seconds: float,
) -> tuple[int, bytes, bytes]:
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=dict(env),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        stdout_bytes, stderr_bytes = proc.communicate(
            input=stdin_bytes, timeout=timeout_seconds
        )
        return proc.returncode, stdout_bytes, stderr_bytes
    except subprocess.TimeoutExpired as exc:
        _terminate_process_group(proc)
        _close_proc_pipes(proc)
        raise ValueError(
            f"pr45 worker timed out after {timeout_seconds}s"
        ) from exc
    except Exception:
        _terminate_process_group(proc)
        _close_proc_pipes(proc)
        raise


def _parse_worker_response(
    returncode: int, stdout_bytes: bytes, stderr_bytes: bytes, *, allowed_statuses: tuple[str, ...] = ("PASS",)
) -> dict[str, Any]:
    if not isinstance(allowed_statuses, tuple) or not allowed_statuses or any(type(s) is not str or not s for s in allowed_statuses):
        raise ValueError("allowed_statuses: expected non-empty tuple of str")
    stdout_text = stdout_bytes.decode("utf-8", errors="replace").strip()
    stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()
    parsed: Any = None
    if stdout_text:
        try:
            parsed = loads_strict(stdout_text)
        except ValueError as exc:
            raise ValueError(
                f"pr45 worker returned malformed JSON (rc={returncode}): {stderr_text or exc}"
            ) from exc
    if returncode != 0:
        err = (
            parsed.get("error")
            if isinstance(parsed, dict) and isinstance(parsed.get("error"), str)
            else (stderr_text or f"worker exited with code {returncode}")
        )
        raise ValueError(err)
    if not isinstance(parsed, dict) or parsed.get("status") not in allowed_statuses:
        raise ValueError(f"pr45 worker failed: {parsed!r}")
    return parsed


def _build_worker_env(work_dir: Path) -> dict[str, str]:
    return {
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": gov1_wheel._clean_system_path(),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "TMPDIR": str(work_dir),
        "TZ": "UTC",
    }


def _prepare_worker_request(
    *,
    wheel_path: Path,
    store_root: Path,
    action: str,
    params: Mapping[str, Any],
    worker_timeout: int,
    require_signed: bool,
    pubkey_raw_base64: str | None,
    duckdb_timeout: int,
) -> tuple[Path, bytes, float]:
    checked_wheel = validate_regular_non_symlink_path(wheel_path, expect_dir=False, label="wheel")
    checked_store = validate_regular_non_symlink_path(store_root, expect_dir=True, label="store_root")
    if type(action) is not str or not action.strip():
        raise ValueError("action: expected non-empty str")
    if not isinstance(params, Mapping):
        raise ValueError("params: expected Mapping")
    if type(require_signed) is not bool:
        raise ValueError("require_signed: expected bool")
    if pubkey_raw_base64 is not None and type(pubkey_raw_base64) is not str:
        raise ValueError("pubkey_raw_base64: expected str or None")
    timeout_seconds = _resolve_subprocess_timeout(worker_timeout)
    duckdb_t = normalize_duckdb_timeout(duckdb_timeout)
    stdin_bytes = canonicalize({
        "action": action, "store_root": str(checked_store), "params": dict(params),
        "require_signed": require_signed, "pubkey_raw_base64": pubkey_raw_base64, "duckdb_timeout": duckdb_t,
    })
    return checked_wheel, stdin_bytes, timeout_seconds


def invoke_pr45_worker(
    *,
    wheel_path: Path,
    store_root: Path,
    action: str,
    params: Mapping[str, Any],
    worker_timeout: int = 60,
    require_signed: bool = False,
    pubkey_raw_base64: str | None = None,
    duckdb_timeout: int = 30,
    ops_source: str | None = None,
    allowed_statuses: tuple[str, ...] = ("PASS",),
) -> dict[str, Any]:
    """Execute `action` inside an isolated `python3 -I -B` subprocess over `--wheel`."""
    checked_wheel, stdin_bytes, timeout_seconds = _prepare_worker_request(
        wheel_path=wheel_path,
        store_root=store_root,
        action=action,
        params=params,
        worker_timeout=worker_timeout,
        require_signed=require_signed,
        pubkey_raw_base64=pubkey_raw_base64,
        duckdb_timeout=duckdb_timeout,
    )
    with tempfile.TemporaryDirectory(prefix="pr45-worker-") as raw_tmp:
        tmp_root = Path(raw_tmp).resolve()
        os.chmod(tmp_root, 0o700)
        pkgs_dir = tmp_root / "pkgs"
        work_dir = tmp_root / "work"
        pkgs_dir.mkdir(mode=0o700)
        work_dir.mkdir(mode=0o700)
        validate_and_extract_wheel_packages(checked_wheel, pkgs_dir)
        worker_script = tmp_root / "worker.py"
        body = WORKER_CORE_SOURCE + (
            _DEFAULT_CORE_ENTRY if ops_source is None else "\n\n" + ops_source
        )
        _write_private_file(worker_script, body.encode("utf-8"))
        rc, out_b, err_b = _exec_worker_subprocess(
            [sys.executable, "-I", "-B", "-S", str(worker_script), str(pkgs_dir)],
            cwd=work_dir,
            env=_build_worker_env(work_dir),
            stdin_bytes=stdin_bytes,
            timeout_seconds=timeout_seconds,
        )
    return _parse_worker_response(rc, out_b, err_b, allowed_statuses=allowed_statuses)


def _fsync_directory(dir_path: Path) -> None:
    dir_fd = os.open(dir_path, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _resolve_writable_parent(parent: Path) -> Path:
    parent.mkdir(parents=True, exist_ok=True)
    abs_parent = Path(os.path.abspath(str(parent)))
    if sys.platform == "darwin" and abs_parent in _MACOS_SYSTEM_SYMLINKS:
        resolved = abs_parent.resolve()
        if not resolved.is_dir():
            raise ValueError(f"out.parent: expected directory at {parent}")
        return resolved
    return validate_regular_non_symlink_path(parent, expect_dir=True, label="out.parent")


def atomic_write_jcs_json(
    out_path: str | Path, payload: Mapping[str, Any], *, allow_overwrite: bool
) -> dict[str, Any]:
    """Atomically write `payload` as canonical JCS UTF-8 JSON to `out_path`."""
    if type(allow_overwrite) is not bool:
        raise ValueError("allow_overwrite: expected bool")
    out = _coerce_path_input(out_path, label="out")
    _check_non_symlink_ancestors(out, label="out")
    if out.is_symlink():
        raise ValueError(f"out: symlink output path forbidden: {out}")
    canonical = canonicalize(dict(payload))
    parent_dir = _resolve_writable_parent(out.parent)
    target = parent_dir / out.name
    if not allow_overwrite and target.exists():
        raise ValueError(f"out: output already exists without --allow-overwrite: {out}")
    fd, tmp_name = tempfile.mkstemp(prefix=".pr45-out-", dir=str(parent_dir))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(canonical)
            stream.flush()
            os.fsync(stream.fileno())
        if allow_overwrite:
            os.replace(tmp_path, target)
        else:
            try:
                os.link(tmp_path, target)
            except FileExistsError as exc:
                raise ValueError(
                    f"out: output already exists without --allow-overwrite: {out}"
                ) from exc
        _fsync_directory(parent_dir)
    finally:
        tmp_path.unlink(missing_ok=True)
    if target.read_bytes() != canonical:
        raise ValueError(f"out: readback verification failed for {out}")
    return {
        "path": str(out),
        "sha256": "sha256:" + hashlib.sha256(canonical).hexdigest(),
        "size_bytes": len(canonical),
    }


def emit_cli_json_result(
    result: Mapping[str, Any], *, out_path: str | Path | None, allow_overwrite: bool
) -> int:
    """Write `result` to `--out` atomically or print canonical JCS JSON to stdout."""
    if out_path is not None:
        info = atomic_write_jcs_json(out_path, result, allow_overwrite=allow_overwrite)
        print(canonicalize(info).decode("utf-8"))
    else:
        print(canonicalize(dict(result)).decode("utf-8"))
    return 0
