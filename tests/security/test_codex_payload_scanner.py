from __future__ import annotations

import json
import os
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.security._codex_fixtures import GOVERNANCE_DIR, run_isolated_script

SCANNER_SCRIPT = GOVERNANCE_DIR / "scan_codex_payload.py"
_EQ = b"="
_VAL = b"SyntheticCredentialValue987"
_LIT = b"literalCredentialValue"


def _run_scanner(
    tmp_path: Path,
    payload: bytes,
    paths: list[dict[str, object]] | None = None,
    *,
    content_only: bool = False,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    payload_path = tmp_path / "scan-payload.bin"
    payload_path.write_bytes(payload)
    if content_only:
        return run_isolated_script(
            SCANNER_SCRIPT, "--content-only", str(payload_path), cwd=cwd, env=env
        )
    manifest_path = tmp_path / "scan-manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "diff_sha256": "a" * 64,
                "paths": paths
                or [{"path": "safe.py", "diff_sha256": "b" * 64, "line_ranges": [[1, 1]]}],
            }
        ),
        encoding="utf-8",
    )
    return run_isolated_script(
        SCANNER_SCRIPT, str(manifest_path), str(payload_path), cwd=cwd, env=env
    )


_PROHIBITED_ASSIGNMENT_PROBES = (
    b"access_token" + _EQ + b"ABCd1234efGH5678ijKL90mn",
    b"password: " + b'"hunter2"',
    b'"access_token": "abc123def456"',
    b"client_secret" + _EQ + b"Xy!z@abc#123$%^",
    b"password: " + b'"prod-none-secret"',
    b"api_key" + _EQ + b"hunter2secret",
    b"self.password" + _EQ + b"password",
    b"api_key" + _EQ + b'"actualsecretvalueos.environ"',
    b"password" + _EQ + b'"literalCredential${EMPTY}"',
    b"client_secret" + _EQ + b'"""synthetic-nonpattern-credential-value"""',
    b"client_secret" + _EQ + b"'''synthetic-nonpattern-credential-value'''",
    b"api_key" + _EQ + b'os.getenv("MY_API_KEY","synthetic-nonpattern-credential-value")',
    b"api_key" + _EQ + b"(\n" + b'"synthetic-nonpattern-credential-value"\n)',
    b"api_key" + _EQ + b"{\n" + b'"value":"synthetic-nonpattern-credential-value"\n}',
    b"password:\n  synthetic-nonpattern-credential-value",
    b"api_key" + _EQ + b"settings.api_key",
    b"api_key" + _EQ + b"load_api_key()",
    b"GOOGLE_ADS_CLIENT_SECRET" + _EQ + b'"' + _LIT + b'"',
    b"googleAdsClientSecret" + _EQ + b'"' + _LIT + b'"',
    b"serviceAccountCredentialsJson" + _EQ + b'"' + _LIT + b'"',
    b"+const GoogleAdsClientSecret " + _EQ + b' "' + _LIT + b'";',
    b"+connect(api_key" + _EQ + b'"' + _LIT + b'")',
    b'+{"safe":1,"clientSecret":"' + _LIT + b'"}',
    b"+{safe: 1, client_secret: " + _LIT + b"}",
    b"apikey" + _EQ + b'"' + _LIT + b'"',
    b"apikey := " + b'"' + _LIT + b'"',
    b"+var apiKey string " + _EQ + b' "' + _LIT + b'"',
    b'+password' + _EQ + b'os.getenv("DB_PASSWORD") or "' + _LIT + b'"',
    b'+config["api_key"] ' + _EQ + b' "' + _LIT + b'"',
    b'+config["credentials"].google ' + _EQ + b' "' + _LIT + b'"',
    b'+config["credentials"].google.v2 ' + _EQ + b' "' + _LIT + b'"',
    b'+["api_key"].nested.token ' + _EQ + b' "' + _LIT + b'"',
    b"+containers:\n+  - name: app\n+    env:\n+      - name: API_KEY\n+        value: " + b'"' + _VAL + b'"',
    b"+--api-key" + _EQ + _LIT,
    b"-client-secret " + _LIT,
    b"ENV API_KEY " + _LIT,
    b'ENV ["API_KEY", "' + _LIT + b'"]',
    b"+var (\n+  apiKey string " + _EQ + b' "' + _LIT + b'"\n+)',
    b"apiKey ??" + _EQ + b' "' + _LIT + b'"',
    b"clientSecret ||" + _EQ + b' "' + _LIT + b'"',
    b"apiKey " + _EQ + b" process.env.API_KEY\n+  || " + b'"' + _LIT + b'"',
    b"api_key " + _EQ + b' os.getenv("API_KEY"), "' + _LIT + b'"',
    b"api_key, timeout " + _EQ + b' "' + _LIT + b'", 5',
    b"(api_key, timeout) " + _EQ + b' ("' + _LIT + b'", 5)',
    b"[apiKey, timeout] " + _EQ + b' ["' + _LIT + b'", 5]',
    b"const { value: apiKey } " + _EQ + b' {value: "' + _LIT + b'"}',
    b"api_key " + _EQ + b' process.env.API_KEY\n+  .concat("' + _LIT + b'")',
    b"api_key " + _EQ + b' process.env.API_KEY\n+  ? safeValue : "' + _LIT + b'"',
    b"api_key: ${API_KEY}\n+  " + _VAL,
    b"timeout, api_key, err " + _EQ + b' 5, "' + _VAL + b'", None',
    b"const [timeout, apiKey, err]: [number, string, Error] " + _EQ + b' [5, "' + _VAL + b'", null]',
    b"[timeout, , apiKey] " + _EQ + b' [5, null, "' + _VAL + b'"]',
    b"const {timeout, apiKey} " + _EQ + b' {apiKey: "' + _VAL + b'", timeout: 5}',
    b"api_key" + _EQ + b"[process.env.API_KEY, 987654321]",
    b"api_keys" + _EQ + b'{"' + _VAL + b'": os.getenv("TENANT_KEY")}',
    b"- name: API_KEY\n  value: " + b'"' + _VAL + b'"',
    b"- name: API_KEY\n  # note\n  value: " + b'"' + _VAL + b'"',
    b"- value: " + b'"' + _VAL + b'"\n  name: API_KEY',
    b"- {name: API_KEY, value: " + b'"' + _VAL + b'"}',
    b'{"value":"' + _VAL + b'","name":"API_KEY"}',
    b"+env: [{name: API_KEY, value: " + b'"' + _VAL + b'"}]',
    b"env:\n  -\n    name: API_KEY\n    value: " + b'"' + _VAL + b'"',
    b"secretKeyRef: " + _VAL,
    b"secretRef: " + _VAL,
    b'subprocess.run(["tool", "--api-key", "' + _VAL + b'"])',
    b'subprocess.run(["tool", "--api-key",\n  "' + _VAL + b'"])',
    b'{"api\\u005fkey":"' + _VAL + b'"}',
    b'{"name":"API\\u005fKEY","value":"' + _VAL + b'"}',
    b"const api\\u005fkey " + _EQ + b' "' + _VAL + b'";',
    b"const api\\u004bey " + _EQ + b' "' + _VAL + b'";',
    b"args:\n  - --api-key\n  - " + _VAL,
    b"    Args:\n      - --api-key\n      - " + _VAL,
    b"args: [--api-key, " + _VAL + b"]",
    b"command:\n  - tool\n  - --client-secret\n  - " + _VAL,
    b"[first, [, apiKey], last] " + _EQ + b' [1, [0, "' + _VAL + b'"], 2]',
    b"api_key: >-\n  " + _VAL,
    b'safe = "a\\""; api_key = "' + _VAL + b'"',
    b"const [" + b", ".join(([b"safeTarget"] * 3000) + [b"apiKey"]) + b"] " + _EQ + b" [" + b", ".join(([b"0"] * 3000) + [b'"' + _VAL + b'"']) + b"]",
)


_SAFE_ASSIGNMENT_PROBES = (
    b"api_key" + _EQ + b"${MY_API_KEY}",
    b"api_key_value" + _EQ + b"${MY_API_KEY}",
    b"token" + _EQ + b"${MY_API_KEY}",
    b"GoogleAdsClientSecret" + _EQ + b"${MY_API_KEY}",
    b"+const GoogleAdsClientSecret " + _EQ + b" process.env.MY_API_KEY;",
    b"+connect(api_key" + _EQ + b'os.getenv("MY_API_KEY"))',
    b"activation_authorization_status" + _EQ + b"pending_authorization",
    b"passwordless" + _EQ + b"true",
    b"credentialless" + _EQ + b"true",
    b"api_keyboard_layout" + _EQ + b"compact",
    b"+var apiKey string " + _EQ + b' getenv("MY_API_KEY")',
    b'+config["api_key"] ' + _EQ + b' os.getenv("MY_API_KEY")',
    b"+--api-key" + _EQ + b"${MY_API_KEY}",
    b"api_key" + _EQ + b"<MY_API_KEY>",
    b"password" + _EQ + b'os.environ["DB_PASSWORD"]',
    b"password" + _EQ + b'os.environ.get("DB_PASSWORD")',
    b"-authorization" + _EQ + b"load_customer_membership_diagnostic_authorization()",
    b'password' + _EQ + b'"changeme"',
    b'api_key' + _EQ + b'"xxxxxxxxxx"',
    b'password' + _EQ + b'"none"',
    b'password' + _EQ + b'"not-set"',
    b'api_key' + _EQ + b'"example-token"',
    b"ENV API_KEY ${MY_API_KEY}",
    b'assert api_key == os.getenv("MY_API_KEY")',
    b"if api_key!=expected_value: pass",
    b"if (clientSecret === process.env.CLIENT_SECRET) {}",
    b"if (clientSecret!==process.env.CLIENT_SECRET) {}",
    b"googleAdsCustomerId" + _EQ + b"placeholder",
    b"googleAdsSearchQuery" + _EQ + b"placeholder",
    b"(api_key, timeout) " + _EQ + b' (os.getenv("API_KEY"), 5)',
    b"const [apiKey, timeout]: [string, number] " + _EQ + b" [process.env.API_KEY, 5]",
    b"const {timeout, apiKey} " + _EQ + b" {apiKey: process.env.API_KEY, timeout: 5}",
    b"api_key" + _EQ + b"[process.env.API_KEY, ${SECOND_API_KEY}]",
    b"api_keys" + _EQ + b'{"primary": os.getenv("PRIMARY_KEY"), "meta": process.env.META_KEY}',
    b"- name: API_KEY\n  value: ${API_KEY}",
    b"- name: API_KEY\n  valueFrom:\n    secretKeyRef:\n      name: app-secrets\n      key: api-key",
    b"- {name: API_KEY, valueFrom: {configMapKeyRef: {name: app-config, key: api-key}}}",
    b"envFrom:\n  - secretRef:\n      name: app-secrets",
    b"secretName: app-secrets",
    b"configMapName: app-config",
    b'subprocess.run(["tool", "--api-key", str(os.getenv("API_KEY"))])',
    b'parser.add_argument("--api-key", action="store_true")',
    b'SUPPORTED_FLAGS = ["--api-key", "--timeout"]',
    b"api_key" + _EQ + b'os.getenv("API_KEY")\n\n[1, 2, 3]',
    b"- name: API_KEY\n  value: >-\n    ${API_KEY}",
    b"- name: LOG_LEVEL\n  value: info",
    b"const api\\u005fkey " + _EQ + b" process.env.API_KEY;",
    b"args: [--api-key, ${API_KEY}]",
    b'click.option("--api-key", "api_key", envvar="API_KEY")',
    b"campaignIdeaCount" + _EQ + b"123456",
    b"researchQueries" + _EQ + b'["synthetic trend"]',
    b'note = "escaped \\" # not a comment"; api_key = "${API_KEY}"',
    b"# api_key " + _EQ + b' "' + _VAL + b'"\n// password ' + _EQ + b' "' + _VAL + b'"\n/* secret ' + _EQ + b' "' + _VAL + b'" */',
)


def test_direct_imports_expose_modular_interfaces() -> None:
    from tooling.governance.codex_scan import classifiers, matcher, patterns, syntax
    from tooling.governance.scan_codex_payload import main, scan

    assert patterns.MAX_PAYLOAD_BYTES == 1_048_576
    assert patterns.MAX_LOGICAL_STATEMENT_BYTES == 524_288
    assert patterns.MAX_FLOW_NESTING == 64
    assert callable(syntax.mask_comments)
    assert callable(syntax.semantic_assignment_view)
    assert callable(syntax.normalized_lines_with_offsets)
    assert callable(syntax.logical_statements)
    assert callable(syntax.assignment_operator_span)
    assert callable(syntax.split_top_level)
    assert callable(syntax.strip_outer_group)
    assert callable(syntax.strip_yaml_inline_comment)
    assert callable(syntax.decode_structured_scalar)
    assert callable(syntax.flow_mapping)
    assert callable(classifiers.valid_cpf)
    assert callable(classifiers.valid_cnpj)
    assert callable(classifiers.is_safe_structured_reference_key)
    assert callable(classifiers.is_allowed_assignment_value)
    assert callable(classifiers.is_sensitive_assignment_field)
    assert callable(classifiers.is_provider_identifier_field)
    assert callable(classifiers.is_raw_sensitive_field)
    assert callable(classifiers.is_safe_reference_container_field)
    assert callable(matcher.load_manifest)
    assert callable(matcher.assignment_matches)
    assert callable(matcher.sensitive_assignment_contains_prohibited_value)
    assert callable(matcher.assignment_contains_provider_identifier)
    assert callable(matcher.assignment_contains_raw_sensitive_data)
    assert callable(matcher.scan_payload)
    assert callable(scan) and callable(main)
    found = matcher.assignment_matches(b'api_key = "x"')
    assert len(found) == 1 and isinstance(found[0], syntax.AssignmentMatch)


def test_isolated_python_ignores_sidecar_modules_and_cwd(tmp_path: Path) -> None:
    for mod in ("json.py", "re.py", "_codex_sys.py", "patterns.py", "syntax.py", "classifiers.py", "matcher.py"):
        (tmp_path / mod).write_text("raise SystemExit(42)\n", encoding="utf-8")
    env = {"PYTHONPATH": str(tmp_path), "PATH": "/usr/bin:/bin"}
    clean = _run_scanner(tmp_path, b"value = 1\n", content_only=True, cwd=tmp_path, env=env)
    assert clean.returncode == 0, clean.stderr
    rejected = _run_scanner(tmp_path, b"api_key" + _EQ + b'"' + _VAL + b'"', content_only=True, cwd=tmp_path, env=env)
    assert rejected.returncode == 1
    assert rejected.stderr.strip() == "ASSIGNED_SECRET"


def test_cli_usage_and_invalid_inputs(tmp_path: Path) -> None:
    bad_args = run_isolated_script(SCANNER_SCRIPT, "--content-only")
    assert bad_args.returncode == 2
    missing_payload = _run_scanner(tmp_path, b"x", content_only=True)
    assert missing_payload.returncode == 0
    invalid = run_isolated_script(SCANNER_SCRIPT, str(tmp_path / "missing.json"), str(tmp_path / "missing.bin"))
    assert invalid.returncode == 2
    assert "PAYLOAD_SCAN_INVALID" in invalid.stderr
    bad_manifest = tmp_path / "bad.json"
    bad_manifest.write_text("{not-json", encoding="utf-8")
    payload_file = tmp_path / "ok.bin"
    payload_file.write_bytes(b"safe = 1\n")
    invalid_manifest = run_isolated_script(SCANNER_SCRIPT, str(bad_manifest), str(payload_file))
    assert invalid_manifest.returncode == 2
    assert "PAYLOAD_SCAN_INVALID" in invalid_manifest.stderr


@pytest.mark.parametrize(
    "probe",
    [
        b"-----BEGIN " + b"PRIVATE KEY-----",
        b"-----BEGIN RSA " + b"PRIVATE KEY-----",
        b"AKIA" + b"1234567890ABCDEF",
        b"ghp_" + b"a" * 32,
        b"xoxb-" + b"1234567890-abcdefghij",
        b"AIza" + b"0123456789abcdefGHIJKLMNO_pqrstuvwx",
        b"GOCSPX-" + b"abcdEFGH1234567890ijklMN",
        b"EAA" + b"BsbCS1234567890abcdefghij",
        b"sk-proj-" + b"0123456789abcdefghij",
        b"sk_live_" + b"abcdef1234567890ABCD",
        b"whsec_" + b"abcdef1234567890",
        b"SG." + b"0123456789abcdef" + b"." + b"0123456789abcdef",
        b"SK" + b"0123456789abcdef0123456789abcdef",
        b"Bearer " + b"0123456789abcdefghij",
        b"eyJ" + b"0123456789a" + b"." + b"0123456789b" + b"." + b"0123456789c",
        b"postgresql://appuser:" + b"supersecretpw" + b"@db.internal/app",
    ],
)
def test_rejects_prohibited_secret_material_without_echoing(tmp_path: Path, probe: bytes) -> None:
    from tooling.governance.codex_scan.patterns import PROHIBITED_MATERIAL_PATTERNS, PROHIBITED_MATERIAL_SCAN

    # Compare the combined search to the individual rules across delimiters and case.
    for prefix in (b"", b"x", b"_", b" ", b"\n- "):
        for value in (probe, probe.swapcase(), probe[:-1]):
            sample = prefix + value
            expected = any(rule.search(sample) for rule in PROHIBITED_MATERIAL_PATTERNS)
            assert bool(PROHIBITED_MATERIAL_SCAN.search(sample)) == expected

    res = _run_scanner(tmp_path, probe)
    assert res.returncode == 1
    assert res.stderr.strip() == "SECRET_MATERIAL"
    assert res.stdout == ""
    assert probe.decode() not in res.stderr


def test_accepts_known_safe_material_examples_and_safe_emails(tmp_path: Path) -> None:
    safe_example = b"example_key" + _EQ + b'"' + b"AKIA" + b"IOSFODNN7EXAMPLE" + b'"'
    assert _run_scanner(tmp_path, safe_example).returncode == 0
    bare_domains = (b"example.com", b"example.org", b"example.net", b"localhost")
    subdomains = (b"example", b"example.com", b"example.org", b"invalid", b"localhost", b"test")
    safe_probes = [b"contact=person@" + domain for domain in bare_domains]
    safe_probes.extend(b"contact=person@sub." + suffix for suffix in subdomains)
    for probe in safe_probes:
        assert _run_scanner(tmp_path, probe).returncode == 0, probe
    for real_email in (b"person@notexample.com", b"person@my-example.org", b"customer" + b"@real-domain.com"):
        res = _run_scanner(tmp_path, real_email)
        assert res.returncode == 1
        assert res.stderr.strip() == "CUSTOMER_EMAIL"
        assert real_email.decode() not in res.stderr


def test_validates_cpf_and_cnpj_check_digits_and_pii_patterns(tmp_path: Path) -> None:
    # Construct valid CPF and CNPJ digits dynamically so no static literal appears.
    cpf_base = [5, 2, 9, 9, 8, 2, 2, 4, 7]
    d1 = (sum(v * w for v, w in zip(cpf_base, range(10, 1, -1))) * 10) % 11
    d1 = 0 if d1 == 10 else d1
    d2 = (sum(v * w for v, w in zip(cpf_base + [d1], range(11, 1, -1))) * 10) % 11
    d2 = 0 if d2 == 10 else d2
    valid_cpf = "".join(str(x) for x in cpf_base + [d1, d2]).encode()
    bad_cpf = "".join(str(x) for x in cpf_base + [d1, (d2 + 1) % 10]).encode()

    assert _run_scanner(tmp_path, valid_cpf).returncode == 1
    assert _run_scanner(tmp_path, valid_cpf).stderr.strip() == "CUSTOMER_CPF"
    assert _run_scanner(tmp_path, bad_cpf).returncode == 0
    assert _run_scanner(tmp_path, b"111.111.111-11").returncode == 0

    cnpj_base = [1, 1, 2, 2, 2, 3, 3, 3, 0, 0, 0, 1]
    c1_rem = sum(v * w for v, w in zip(cnpj_base, (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2))) % 11
    c1 = 0 if c1_rem < 2 else 11 - c1_rem
    c2_rem = sum(v * w for v, w in zip(cnpj_base + [c1], (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2))) % 11
    c2 = 0 if c2_rem < 2 else 11 - c2_rem
    valid_cnpj = "".join(str(x) for x in cnpj_base + [c1, c2]).encode()
    bad_cnpj = "".join(str(x) for x in cnpj_base + [c1, (c2 + 1) % 10]).encode()

    assert _run_scanner(tmp_path, valid_cnpj).stderr.strip() == "CUSTOMER_CNPJ"
    assert _run_scanner(tmp_path, bad_cnpj).returncode == 0

    assert _run_scanner(tmp_path, b"123-45-6789").stderr.strip() == "CUSTOMER_SSN"
    for phone_probe in (b"+55 11 98765-4321", b"(11) 98765-4321", b"+1 415 555 2671", b"phone" + _EQ + b"11987654321"):
        assert _run_scanner(tmp_path, phone_probe).stderr.strip() == "CUSTOMER_PHONE"


@pytest.mark.parametrize(
    ("probe", "expected_reason"),
    [
        (b"ad_account" + _EQ + b"act_578432083219820", "PROVIDER_IDENTIFIER"),
        (b"customer_id" + _EQ + b"123-456-7890", "PROVIDER_IDENTIFIER"),
        (b"resource_name" + _EQ + b"customers/1234567890/campaigns/9876543210", "PROVIDER_IDENTIFIER"),
        (b"urn:li:sponsoredAccount:123456", "PROVIDER_IDENTIFIER"),
        (b"google_ads_customer_id" + _EQ + b"1234567890", "PROVIDER_IDENTIFIER"),
        (b"googleAdsCustomerIDsByManager" + _EQ + b"[1234567890]", "PROVIDER_IDENTIFIER"),
        (b"gclid" + _EQ + b"EAIaIQobChMI1234abcd", "CLICK_IDENTIFIER"),
        (b"fbclid: abcd1234efgh5678", "CLICK_IDENTIFIER"),
        (b"search_query" + _EQ + b"raw customer search phrase", "RAW_SENSITIVE_DATA"),
        (b"lead_names" + _EQ + b'["Synthetic Buyer"]', "RAW_SENSITIVE_DATA"),
        (b"rawCRMLeads" + _EQ + b'["Synthetic Buyer"]', "RAW_SENSITIVE_DATA"),
    ],
)
def test_rejects_provider_click_and_raw_sensitive_data(
    tmp_path: Path, probe: bytes, expected_reason: str
) -> None:
    res = _run_scanner(tmp_path, probe)
    assert res.returncode == 1
    assert res.stderr.strip() == expected_reason


def test_prohibited_and_safe_assignment_matrices(tmp_path: Path) -> None:
    for idx, payload in enumerate(_PROHIBITED_ASSIGNMENT_PROBES):
        res = _run_scanner(tmp_path, payload)
        assert res.returncode == 1, f"prohibited probe {idx} unexpectedly passed"
        assert res.stderr.strip() == "ASSIGNED_SECRET", f"probe {idx}: {res.stderr}"
        assert payload.decode() not in res.stderr
    for idx, payload in enumerate(_SAFE_ASSIGNMENT_PROBES):
        res = _run_scanner(tmp_path, payload)
        assert res.returncode == 0, f"safe probe {idx} failed: {res.stderr}"


def test_authorization_loader_exception_is_narrow(tmp_path: Path) -> None:
    loader = b"load_customer_membership_diagnostic_authorization"
    prefix = b"authorization" + _EQ
    for probe in (
        prefix + loader + b'("literal")',
        prefix + loader + b'() or "literal"',
        prefix + b"vault." + loader + b"()",
        prefix + b"load_secret_authorization()",
        prefix + b"arbitrary_loader()",
        b"api_key" + _EQ + loader + b"()",
    ):
        res = _run_scanner(tmp_path, probe)
        assert res.returncode == 1
        assert res.stderr.strip() == "ASSIGNED_SECRET"
    assert _run_scanner(tmp_path, prefix + loader + b"()").returncode == 0


@pytest.mark.parametrize(
    ("manifest_path", "expected_reason"),
    [
        ("data/raw_leads/export.csv", "SENSITIVE_DATA_PATH"),
        ("exports/search_terms/raw.txt", "SENSITIVE_DATA_PATH"),
        ("exports/leads_export.csv", "SENSITIVE_DATA_PATH"),
        ("reports/act_578432083219820.json", "PROVIDER_IDENTIFIER_PATH"),
    ],
)
def test_rejects_sensitive_manifest_paths(
    tmp_path: Path, manifest_path: str, expected_reason: str
) -> None:
    res = _run_scanner(
        tmp_path,
        b"aggregate only",
        [{"path": manifest_path, "diff_sha256": "b" * 64, "line_ranges": [[1, 1]]}],
    )
    assert res.returncode == 1
    assert res.stderr.strip() == expected_reason


def test_fails_closed_on_resource_bounds_and_ambiguous_payloads(tmp_path: Path) -> None:
    assert _run_scanner(tmp_path, b"x" * 1_048_577).stderr.strip() == "AMBIGUOUS_OVERSIZE_PAYLOAD"
    assert _run_scanner(tmp_path, b"GIT " + b"binary patch\n").stderr.strip() == "AMBIGUOUS_BINARY_PAYLOAD"
    assert _run_scanner(tmp_path, b"ENCODING=" + b"BASE64\n").stderr.strip() == "AMBIGUOUS_BINARY_PAYLOAD"
    assert _run_scanner(tmp_path, b"\xff\xfe\x00").stderr.strip() == "AMBIGUOUS_NON_UTF8_PAYLOAD"

    over_nested = _run_scanner(tmp_path, b"{" * 65 + b"}" * 65)
    assert over_nested.returncode == 2
    assert "PAYLOAD_SCAN_INVALID" in over_nested.stderr

    oversized_stmt = _run_scanner(tmp_path, b"api_key = (\n" + b"x" * 524_289 + b"\n)")
    assert oversized_stmt.returncode == 2
    assert "PAYLOAD_SCAN_INVALID" in oversized_stmt.stderr

    overlong_go = _run_scanner(
        tmp_path,
        b"apiKey,\n"
        + b"".join(f"target{i},\n".encode() for i in range(64))
        + b'tail =\nloadValues(os.Getenv("API_KEY"))',
    )
    assert overlong_go.returncode == 2
    assert "PAYLOAD_SCAN_INVALID" in overlong_go.stderr

    assert _run_scanner(tmp_path, b"+const ordinaryValue = 1;\n" * 15_000).returncode == 0


_CPU_BOUND_ATTEMPTS = 3


def _best_cpu_time(run: Callable[[], object], expected: object, bound: float) -> float:
    """Repeat slow measurements with cold classifier caches and the same bound."""
    from tooling.governance.codex_scan import classifiers

    cached_classifiers = (
        classifiers.is_sensitive_assignment_field,
        classifiers.is_provider_identifier_field,
        classifiers.is_raw_sensitive_field,
        classifiers.is_safe_reference_container_field,
    )
    best = float("inf")
    for _ in range(_CPU_BOUND_ATTEMPTS):
        for classify in cached_classifiers:
            classify.cache_clear()
        started = time.process_time()
        result = run()
        best = min(best, time.process_time() - started)
        assert result == expected
        if best < bound:
            break
    return best


@pytest.mark.parametrize(
    "adversarial_payload",
    [
        b"a[b]" + b".a" * 40,
        b"[a]" + b".b" * 40,
        b"a" + b" " * 10_000,
        b"a:" + b" " * 10_000,
        b"a: " * 20_000,
        b"a: " * 20_000 + b"\nx == 1",
        b"a." * 200_000,
    ],
)
def test_scanner_redos_inputs_complete_quickly(
    tmp_path: Path, adversarial_payload: bytes
) -> None:
    from tooling.governance.scan_codex_payload import scan

    payload_path = tmp_path / "redos.bin"
    payload_path.write_bytes(adversarial_payload)
    elapsed = _best_cpu_time(lambda: scan(None, payload_path), None, 0.5)
    assert elapsed < 0.5, f"scan took {elapsed:.3f}s"


def test_scanner_k8s_monotonically_indented_blocks_linear_time(tmp_path: Path) -> None:
    from tooling.governance.codex_scan.matcher import _kubernetes_matches_from_lines
    from tooling.governance.scan_codex_payload import scan

    bounded_lines = tuple(f"{'  ' * (idx % 200)}- a: |-\n".encode() for idx in range(4_000))
    path = tmp_path / "wrapped.yaml"
    path.write_bytes(b"".join(bounded_lines))
    elapsed = _best_cpu_time(lambda: scan(None, path), None, 0.5)
    assert elapsed < 0.5, f"scan took {elapsed:.3f}s"

    monotonic_lines = tuple(f"{' ' * idx}- a: |-".encode() for idx in range(4_000))
    k8s_elapsed = _best_cpu_time(
        lambda: _kubernetes_matches_from_lines(monotonic_lines), (), 0.2
    )
    assert k8s_elapsed < 0.2, f"k8s scan took {k8s_elapsed:.3f}s"


def test_scanner_rejects_symlinks_fifos_dirs_and_oversized_manifests(
    tmp_path: Path,
) -> None:
    valid_payload = tmp_path / "valid.bin"
    valid_payload.write_bytes(b"safe = 1\n")
    valid_manifest = tmp_path / "valid.json"
    valid_manifest.write_text('{"diff_sha256":"' + "a" * 64 + '","paths":[]}', encoding="utf-8")

    sym_payload = tmp_path / "sym-payload.bin"
    sym_payload.symlink_to(valid_payload)
    sym_manifest = tmp_path / "sym-manifest.json"
    sym_manifest.symlink_to(valid_manifest)

    fifo_payload = tmp_path / "fifo-payload.bin"
    os.mkfifo(fifo_payload)
    fifo_manifest = tmp_path / "fifo-manifest.json"
    os.mkfifo(fifo_manifest)

    dir_target = tmp_path / "dir-target"
    dir_target.mkdir()
    big_manifest = tmp_path / "big-manifest.json"
    big_manifest.write_bytes(b'{"diff_sha256":"' + b"a" * 64 + b'","paths":[]}' + b" " * 1_048_577)

    for m_arg, p_arg in (
        ("--content-only", str(sym_payload)),
        ("--content-only", str(fifo_payload)),
        ("--content-only", str(dir_target)),
        (str(sym_manifest), str(valid_payload)),
        (str(fifo_manifest), str(valid_payload)),
        (str(dir_target), str(valid_payload)),
        (str(big_manifest), str(valid_payload)),
    ):
        res = run_isolated_script(SCANNER_SCRIPT, m_arg, p_arg)
        assert res.returncode == 2
        assert "PAYLOAD_SCAN_INVALID" in res.stderr


def test_mask_comments_preserves_quotes_escapes_and_newlines() -> None:
    from tooling.governance.codex_scan.syntax import mask_comments

    plain = b"plain = 1\nnext_val = 'ok'\n"
    assert mask_comments(plain) is plain

    sample = (
        b'a = "keep # hash // slash /* c */" # drop\n'
        b"b = 'esc \\' # keep' // drop2\r\n"
        b'c = "esc newline \\\nstill string # ok" /* blk\r\nline */ + x\n'
    )
    masked = mask_comments(sample)
    assert b'"keep # hash // slash /* c */"' in masked
    assert b"'esc \\' # keep'" in masked
    assert b'"esc newline \\\nstill string # ok"' in masked
    assert b"drop" not in masked and b"blk" not in masked
    assert masked.count(b"\r\n") == 2 and masked.endswith(b" + x\n")
    assert mask_comments(b'"unclosed # keep\\') == b'"unclosed # keep\\'
    unclosed_blk = mask_comments(b"x = 1 /* open\nsecret")
    assert unclosed_blk == b"x = 1        \n      "
