# Commands

- `make check`: build and vet with `-tags kumi`, the integration tests included. Run it before every commit.
- `make test`: unit tests of every package but `kagi/e2e`. No database.
- One test: `go test -tags kumi ./kagi/identity/command -run TestName`.
- `make lint`: runs `go mod vendor`, then `golangci-lint` (gofumpt only). `make lint-install` pins the CI version.
- `make test-integration` and `make e2e`: Testcontainers (Postgres, Kafka). They need Docker.
- After a `/v1` route or scope change: `go test -tags kumi ./kagi/identity/httpapi -run TestCommitted -update` regenerates `kagi/api/openapi/kagi.v1.yaml` and the access matrix, `kagi.v1.access.csv`.
- After Kura, Nagare, Kanri or Kiroku changes its `x-kumi-scopes`: `make contracts`, then `make contracts-check`. Both read the contracts from `PRODUCTS_DIR` (default `..`).

# Code style

- Casdoor code we do not touch gets no Go tests by obligation. All Kumi code, including a change made in place in a
  Casdoor function, has unit tests and, when it touches the database or the process, Testcontainers integration tests
  under `-tags 'integration kumi'` (`kagi/e2e`). A bug fixed in the engine gets the test that would have caught it (ADR 31).
- Keep comments sparse: only for genuinely non-obvious mechanics, not one per block.

# Casdoor code is ours

Change Casdoor code in place when Kagi needs other behavior (ADR 31). Do not wrap it, patch around it from a `kumi_*`
file, or run DDL outside xorm: the engine's `Sync2` owns the `casdoor` schema from the struct tags and drops what they
do not declare.

# No frontend

Kagi has no frontend. The engine serves no login page and no static file: the Kumi console (Mado) signs people in,
recovers passwords and administers the tenant through Kagi's `/v1` (ADR 30), and the engine's public surface is `/v1`
plus the OAuth and OIDC protocol (`routers/kumi.go`). The `web` and `web-old` frontends of the upstream were removed in
ADR 30 phase B; do not bring back pages, static serving or their `/api` routes.

# Gotchas

- Without `-tags kumi` the build fails on purpose (`kumi_build_tag.go`). The upstream targets `make run`, `make backend`
  and `make ut` do not pass it. Run with `go run -tags kumi .`.
- Integration tests carry `//go:build integration` and need `-tags 'integration kumi'`.
- `vendor/` is gitignored. `golangci-lint` reads it (`modules-download-mode: vendor`), so `make lint` regenerates it.
- `go.mod` requires the libs by published version, with no `replace`. Bump them with tools `scripts/release/libs-bump.sh <version>`; try an unreleased libs change from a `go.work` outside the repos. CI uses `GOWORK=off`.
- The `exclude` in `go.mod` keeps an old module out of a workspace, which would provide a package of `google.golang.org/grpc` twice. Without a workspace it changes nothing.
- Every key of `conf/app.conf` can be overridden by an env var of the same name (`conf.GetConfigString`).
- One database, two schemas: the engine's `casdoor` and Kagi's `<DATABASE_SCHEMA>_identity` (`kagi/migrations/README.md`).

# Boundaries

- Kagi issues tokens and owns identity. Plans, quotas and the tenant lifecycle belong to Kanri, which pushes state with
  `PUT /v1/tenants/{tenant_id}`.
- Platform-only profiles and scopes never go to a client tenant (ADR 26).
- Kura is the product; Nagare and Kiroku are extensions the client turns on and off (ADR 41). The state's `products` field has both, on or off.
- `audit_log` stays: with Kiroku off it is the only record of access changes (ADR 41). A platform caller that acts in
  another tenant goes through `finishInBothTrails`, and the fact in that tenant says it was an operator.
- Provisioning creates only the console of a tenant, never a general admin app (ADR 42).
- No route creates an app in another tenant or answers its secret. The platform invites the first admin (ADR 42), who
  creates the tenant's apps. An e2e that needs a customer's credential uses `enterFirstAdmin`, or `seedAdminApp` when
  the invitation is not under test.
- The link of an invitation goes only in the email. No answer, audit entry or log has it, nor a password of a customer.
- The platform invites, resends and cancels only until a person enters the tenant (ADR 42). `finishSignIn` records the
  first entry in `tenants.entered_at`, which nothing clears. A command that depends on it holds `LockTenant` for all its
  effects, the engine's included.
- A scope only an operator may hold needs a second operator to be in force. `applyAccess` (`command/operators.go`) is the
  only place that computes the effective scopes of a person, and takes out what nobody confirmed. A new way of granting
  goes through it.
- The platform never learns the address of a recovery contact: no answer, audit entry, error or log has it.
- The engine signs a request in only by its `Authorization` header (`routers/auto_signin_filter.go`), with no session
  kept. A person's password is checked only behind `/v1/sign-in`.
- `readKumiCaller` is the only place that decides `kumi_caller` (ADR 42). It reads columns of the application and the
  organization of the person, never an attribute or a property a tenant can set.
- The apps of the services of Kumi (`domain.ListServices`) follow `KAGI_SERVICES` through
  `ReconcileServices`, their only writer, and prove themselves only with their own key. Their scopes are the ones that
  name the service in `callers`.
- The declaration of the scope decides who calls a route (ADR 42): `callers`, `tenant` and the marks in
  `adapters/catalog/scopes.yaml`, enforced by `kumi-auth` before the command. A command never asks who the caller is;
  `TestOnlyKumiAuthTellsCallersApart` fails on it. A route without a scope declares why, with `open` in its operation or
  in `kumi/routes.go`.
- `Catalog.IsHeldBy` says what a kind of caller may hold. The grants, the effective scopes and the token
  (`kumi.UseScopeRule`) all ask it. A command that changes how a person signs in calls `checkOutranks`, and one that
  changes how the tenant signs in calls `checkSignInChange`.
- A scope that changes its name goes in `replacedScopes`, and `MigrateGrants` rewrites the stored grants at the start.
  There are no aliases.
- The state of a tenant, which only the Kanri applies (`kagi:tenants:apply`), is audited
  only in the tenant, because the Kanri already wrote the operator's act in both trails.
- Do not hand edit `kagi/api/openapi/kagi.v1.*` or `kagi/identity/adapters/catalog/products/*.yaml`: both are generated.
