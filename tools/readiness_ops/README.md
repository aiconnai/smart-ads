# Readiness Ops Helpers (`NON-PRODUCTION`, `effect_authorized: false`)

Adapters and offline CLIs outside the `smart_ads` wheel closing PR-5 operational readiness gaps:

- `authenticated_clock.py`: `SignedHttpClockAdapter` implements `ClockAttestationPort`, fetches HTTPS (or explicit loopback) signed `smart_ads/clock_attestation/v1` payloads with cumulative socket timeouts and media checks, verifies P1 signatures via `P1SignatureVerifierPort`, enforces `<= 1000 ms` uncertainty and monotonicity, and exposes conservative `ClockInterval` samples for `PostgresProtectedRuntime`.
- `verified_d4_admin.py`: `Ed25519D4Verifier`, `verified_install_installation`, and `verified_publish_key_state` validate config digests, store objects (`HEAD`, `STATE`, `CHECKPOINT`, `REGISTRY`), real Ed25519 P1 signatures and historical key authorization, and monotonic epoch/predecessor/checkpoint bindings BEFORE invoking `tools.d4_runtime.admin`.
- `pipeboard_transport.py`: `PipeboardHttpTransport` + `PipeboardHttpTransportFactory` + `BearerCredentialPort` / `ZeroizableCredentialHandle` implementing `ProviderTransportPort` / `TransportFactoryPort` using `build_pipeboard_insights_request` and `transform_pipeboard_response_to_batch` (`PrivatePipeboardBindingBoundary`), one-shot enforcement, and redacted outcomes.
- `meta_reference_harness.py`: `MetaReferenceHarness` implementing an independent Meta Graph Insights reference path (`Decimal` minor-unit conversion, `native_request_projection/v1`, single-page/paging-rejection enforcement, `reconcile_7b_fact_sets`).
- `cert7b_cli.py`: offline builder (`build-gate3-selection`) for canonical 19-member `Gate3SelectionReceipt` drafts, shape validator (`validate-7b-shape`, `effect_authorized: false`), and full `build_and_verify_7b_record`.
