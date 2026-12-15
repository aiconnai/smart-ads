# Readiness Ops Helpers (`NON-PRODUCTION`, `effect_authorized: false`)

Adapters and offline CLIs outside the `smart_ads` wheel closing PR-5 operational readiness gaps:

- `authenticated_clock.py`: `SignedHttpClockAdapter` fetches HTTPS (or explicit loopback) signed `smart_ads/clock_attestation/v1` payloads, verifies P1 signatures via `P1SignatureVerifierPort`, enforces `<= 1000 ms` uncertainty and monotonicity, and exposes conservative `ClockInterval` samples for `PostgresProtectedRuntime`.
- `verified_d4_admin.py`: `verified_install_installation` and `verified_publish_key_state` validate config digests, store objects, envelope signatures, and monotonic epoch/checkpoint bindings BEFORE invoking `tools.d4_runtime.admin`.
- `pipeboard_transport.py`: `PipeboardHttpTransport` + `PipeboardHttpTransportFactory` + `ZeroizableCredentialHandle` implementing `ProviderTransportPort` / `TransportFactoryPort` with bounded HTTPS/loopback requests, credential zeroization, and redacted errors.
- `meta_reference_harness.py`: `MetaReferenceHarness` implementing an independent Meta Graph Insights reference path (`Decimal` minor-unit conversion, `native_request_projection/v1`, `reconcile_7b_fact_sets`).
- `cert7b_cli.py`: offline builder and verifier CLI for Gate 3 selection drafts (`effect_authorized: false`) and `certification_7b_record/v1`.
