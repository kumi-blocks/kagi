# Domain rules of Kagi

What the service does and must keep doing. The ADRs of `kumi-blocks/architecture` say why. Update this file in the
same commit that changes the behavior.

- Kagi issues tokens and owns identity. Plans, quotas and the tenant lifecycle belong to Kanri, which pushes state with
  `PUT /v1/tenants/{tenant_id}`.
- Platform-only profiles and scopes never go to a client tenant (ADR 26).
- Kura and Mamori are the products; Nagare and Kiroku are extensions the client turns on and off (ADR 41). The state's `products` field also has the extensions, on or off.
- `audit_log` stays: with Kiroku off it is the only record of access changes (ADR 41). A platform caller that acts in
  another tenant goes through `finishInBothTrails`, and the fact in that tenant says it was an operator.
- Provisioning creates only the console of a tenant, never a general admin app (ADR 42).
- No route creates an app in another tenant or answers its secret. The platform invites the first admin (ADR 42), who
  creates the tenant's apps. An e2e that needs a customer's credential uses `enterFirstAdmin`, or `seedAdminApp` when
  the invitation is not under test.
- The link of an invitation goes only in the email. No answer, audit entry or log has it, nor a password of a customer.
- Who grants a scope holds it. A scope that takes only apps, which no person can hold, is granted by who holds every scope
  of the tenant-admin (ADR 42 rule 8). A scope of a Kumi service or a separated one has no such exception.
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
  `ReconcileServices`, their only writer, and prove themselves only with their own key: the token endpoint refuses the
  secret of such an app. Their scopes are the ones that name the service in `callers`, without the ones of tenant `own`.
  A service with no other scope has no app in the platform tenant.
- A service acts in a customer only through a connection (ADR 43 section 7), the app `<service>-connection` of that
  tenant. Only a person of the tenant creates and deletes it, with a recent second factor, and no route of `/v1/apps`
  reaches it. Its scopes are the ones of tenant `own` that name the service. `KumiConnection` marks it in the engine, and
  outside the platform tenant `service:<name>` comes only from it.
- `ReconcileConnections` makes the connections follow `KAGI_SERVICES` at the start: the address of the keys, and disabled
  while the service is out. It never creates one nor adds a scope, because that is the consent of the person. Activating
  a tenant turns on only the connections whose service is in the installation.
- Deleting a connection always revokes its client, also when it is already gone, and the next one has the same client id.
- The IP allowlist does not apply to a connection: the list protects a secret that may leak, and a connection has none.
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
- A TOTP passcode and a recovery code sign in once, also when the requests are parallel or reach different replicas. The
  passcode that enrols the secret counts as used. The limit of wrong codes is of the person, in the database, whatever
  the flow, the IP or the replica; `POST /v1/users/{user_id}/unlock` clears it.
  A passcode already used answers `KAGI-0057` and counts neither there nor in the flow, only for the IP; it does not
  clear the wrong ones.
- Kagi publishes on `kagi.actor.v1` the display name of each person and app, never the email, and the Kiroku shows it in
  the trail (ADR 27). `actor_names` keeps what was published. A change writes there, and in the outbox, in the
  transaction of its audit entry. The worker `actor-names` publishes what is missing, 200 names at a time and one pass
  an hour, so a revocation never waits behind the names of the whole installation.
- Removing a person forgets the name for good. Only a removal does: a person missing from the engine is not forgotten,
  because it has no way back. A removed app keeps its name, which is not of a person, and a connection comes back with the same client id.
