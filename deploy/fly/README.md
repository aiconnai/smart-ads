# Fly.io manifests (NON-PRODUCTION)

Both apps use São Paulo (`gru`) and check readiness with `GET /healthz` on
port 8080. The MCP app is stateless. Run exactly one clock Machine with the
`smart_ads_clock_floor` volume mounted at `/data`. These manifests declare
`effect_authorized: false`. Set the app names to the intended disposable
environment before deployment.

Use the repository root as the Docker build context, with the built
`smart_ads` wheel in `dist/` and the host integration present under
`tools/runtime_host/`. The MCP build target runs
`tools.runtime_host.mcp_entrypoint`, and the clock target expects
`tools.runtime_host.clock_entrypoint`. Both host processes must listen on
`0.0.0.0:8080`. The MCP readiness check passes once a verified snapshot is active.

For an authorized disposable deployment, run from the root of the integrated
checkout. [Fly.io build configuration](https://docs.fly.io/reference/configuration/#the-build-section)

```sh
fly deploy . --config deploy/fly/fly.toml
fly deploy . --config deploy/fly/clock.fly.toml --ha=false
```

Keep the clock Machine count at one across deploys and reuse its existing floor
volume. The clock process needs write access to the volume as UID and GID 65532.
[Fly.io deploy options](https://docs.fly.io/flyctl/cmd/fly_deploy)

Inject the Neon direct DSN and Tigris S3 credentials only with
`fly secrets set` on the MCP app. Use the direct PostgreSQL endpoint with no
`-pooler` suffix. Use the same secret injection mechanism for the Hermes
bearer on the MCP app and clock signing credentials on the clock app.
Keep all secret values out of both TOML files, source, and build arguments.
[Fly.io app secrets](https://docs.fly.io/apps/secrets/)
