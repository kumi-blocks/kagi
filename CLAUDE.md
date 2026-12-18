# Code style

- Casdoor code we do not touch gets no Go tests by obligation. All Kumi code, including a change made in place in a
  Casdoor function, has unit tests and, when it touches the database or the process, Testcontainers integration tests
  under `-tags 'integration kumi'` (`kagi/e2e`). A bug fixed in the engine gets the test that would have caught it (ADR 31).
- Keep comments sparse: only for genuinely non-obvious mechanics, not one per block.

# No frontend

Kagi has no frontend. The engine serves no login page and no static file: the Kumi console (Mado) signs people in,
recovers passwords and administers the tenant through Kagi's `/v1` (ADR 30), and the engine's public surface is `/v1`
plus the OAuth and OIDC protocol (`routers/kumi.go`). The `web` and `web-old` frontends of the upstream were removed in
ADR 30 phase B; do not bring back pages, static serving or their `/api` routes.
