# This file

Only commands, code conventions and traps that the code does not show. What the product does, and why, goes in
`docs/domain-rules.md` or in an ADR, never here. Read `docs/domain-rules.md` before changing behavior. A new line here
must name something an agent would get wrong without it.

# Commands

- Every push to `develop` that changes more than Markdown needs `make pre-push` green, after `git pull --rebase`. If `develop` moved during the run, rebase, and repeat it only when the new commits touch code that your change uses or changes. It runs what the CI runs plus the Docker suites. The CI does not run those, so a push without it can break `develop` with no red check. Never add a `push` or `pull_request` trigger to `integration.yml`: Actions minutes are limited. It needs the sibling checkouts of the products at `develop`.
- `make contract-gate` (in `pre-push`) refuses a commit that breaks the contract without a reason. Say it in the last lines of that commit's message, as `Api-Breaking: <reason>`, and never only to get past the check: first ask whether the break was meant.
- `make vuln` (govulncheck) and `make secrets` (gitleaks on the commits out of `develop`) are part of `pre-push`. In a container that blocks vuln.go.dev, build the database from the module `golang.org/x/vulndb` (`cmd/indexdb` over `data/osv`) and set `VULN_DB=file://<dir>`. A false positive of gitleaks gets `gitleaks:allow` on its line.
- `make check`: build and vet with `-tags kumi`, the integration tests included. Run it before every commit.
- `make test`: unit tests of every package but `kagi/e2e`. No database.
- One test: `go test -tags kumi ./kagi/identity/command -run TestName`.
- `make lint`: runs `golangci-lint`, with every linter on `kagi/` and `kumi/` and only gofumpt on the engine. `make lint-install` pins the CI version.
- `make test-integration` and `make e2e`: Testcontainers (Postgres, Kafka). They need Docker.
- After a `/v1` route or scope change: `go test -tags kumi ./kagi/identity/httpapi -run TestCommitted -update` regenerates `kagi/api/openapi/kagi.v1.yaml` and the access matrix, `kagi.v1.access.csv`.
- After Kura, Mamori, Nagare, Kanri or Kiroku changes its `x-kumi-scopes`: `make contracts`, then `make contracts-check`. Both read the contracts from `PRODUCTS_DIR` (default `..`).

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
- `vendor/` is gitignored and only the upstream `make backend-vendor` uses it. Delete one that an older `make lint` left: it breaks the build after a change of `go.mod`, here and in the tests of Kanri and Mado that build Kagi.
- `go.mod` requires the libs by published version, with no `replace`. Bump them with tools `scripts/release/libs-bump.sh <version>`; try an unreleased libs change from a `go.work` outside the repos. CI uses `GOWORK=off`.
- The `exclude` in `go.mod` keeps an old module out of a workspace, which would provide a package of `google.golang.org/grpc` twice. Without a workspace it changes nothing.
- Every key of `conf/app.conf` can be overridden by an env var of the same name (`conf.GetConfigString`).
- One database, two schemas: the engine's `casdoor` and Kagi's `<DATABASE_SCHEMA>_identity` (`kagi/migrations/README.md`).

# Code rules

- A platform caller that writes in another tenant goes through `finishInBothTrails`.
- An e2e that needs a customer's credential uses `enterFirstAdmin`, or `seedAdminApp` when the invitation is not under test.
- Never put an invitation link, a password or the address of a recovery contact in an answer, audit entry, error or log.
- A command that depends on `tenants.entered_at` holds `LockTenant` for all its effects, the engine's included.
- Every new way of granting goes through `applyAccess` (`command/operators.go`), the only place that computes effective scopes.
- `readKumiCaller` is the only place that decides `kumi_caller`. Never derive it from a value a tenant can set.
- `ReconcileServices` is the only writer of the apps of `domain.ListServices`.
- Only `command/connections.go` writes a connection. A block that a service calls through one gets a case against its real binary, as `TestTheKuraDecidesInARealMamori`, skipped without `KAGI_E2E_MAMORI_DIR` (`make e2e` sets it to `../mamori`).
- Declare who calls a route in `adapters/catalog/scopes.yaml` (`callers`, `tenant`, marks). A command never asks who the caller is: `TestOnlyKumiAuthTellsCallersApart` fails on it. A route without a scope says why, with `open` in its operation or in `kumi/routes.go`.
- Ask `Catalog.IsHeldBy` what a kind of caller may hold. A command that changes how a person signs in calls `checkOutranks`; one that changes how the tenant signs in calls `checkSignInChange`.
- A renamed scope goes in `replacedScopes`. No aliases.
- Do not hand edit `kagi/api/openapi/kagi.v1.*` or `kagi/identity/adapters/catalog/products/*.yaml`: both are generated.
