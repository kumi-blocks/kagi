# Kagi's database

Kagi runs on one Postgres database with two schemas (ADR 31, decision 2.1):

| Schema | Tables | Owner of the schema | Who changes it |
|---|---|---|---|
| `casdoor` | the identity engine's (`user`, `organization`, `application`, `token`...) | the engine's role, `kagi_engine` | the engine at its start, from the xorm tags of its structs |
| `kumi_identity` (`DATABASE_SCHEMA` plus `_identity`) | Kagi's (`tenants`, `audit_log`, `outbox`, `signing_keys`, `initial_credentials`, `sign_in_flows`, `sign_in_attempts`, `password_resets`) | the migration role | the goose migrations in `identity/`, applied at the start |

## Settings

| Setting | Value |
|---|---|
| `driverName` | `postgres` |
| `dataSourceName` | `user=kagi_engine password=... host=... port=5432 sslmode=... dbname=kagi search_path=casdoor` |
| `dbName` | `kagi` |
| `DATABASE_URL` | the application role (no superuser, no `BYPASSRLS`) on the database `kagi` |
| `DATABASE_MIGRATION_URL` | the migration role on the database `kagi` |
| `DATABASE_APP_ROLE` | the application role's name |
| `DATABASE_SCHEMA` | `kumi` |

## A new installation

Kagi creates neither the database, nor the engine's role, nor the engine's schema: they are provisioned once, by
whoever installs it, before the first start.

```sql
CREATE ROLE kagi_engine LOGIN PASSWORD '...';
CREATE DATABASE kagi OWNER <migration role>;
\c kagi
CREATE SCHEMA casdoor AUTHORIZATION kagi_engine;
```

The engine connects with `kagi_engine`, never with a superuser. The migrations create `kumi_identity` and grant it
to the application role.

## Moving an installation that has two databases

Until ADR 31 the engine's tables lived in the schema `public` of a database of their own, `casdoor`. To move them,
with Kagi stopped:

```sh
psql -d kagi    -c "CREATE ROLE kagi_engine LOGIN PASSWORD '...'"
psql -d casdoor -c "ALTER SCHEMA public RENAME TO casdoor"
pg_dump -d casdoor -n casdoor --no-owner --no-privileges | psql -d kagi -v ON_ERROR_STOP=1
psql -d casdoor -c "ALTER SCHEMA casdoor RENAME TO public"
psql -d kagi -v ON_ERROR_STOP=1 <<'SQL'
ALTER SCHEMA casdoor OWNER TO kagi_engine;
DO $$
DECLARE name text;
BEGIN
  FOR name IN SELECT tablename FROM pg_tables WHERE schemaname = 'casdoor' LOOP
    EXECUTE format('ALTER TABLE casdoor.%I OWNER TO kagi_engine', name);
  END LOOP;
END $$;
SQL
```

Then point `dataSourceName` and `dbName` at the database `kagi`, start Kagi, and drop the database `casdoor` once
the sign-in works.

## The local development stack

Nothing is kept: recreate the databases. Stop the stack, then

```sh
docker exec -i kumi-stack-postgres psql -U postgres <<'SQL'
DROP DATABASE IF EXISTS casdoor;
DROP DATABASE IF EXISTS kagi;
CREATE ROLE kagi_engine LOGIN PASSWORD '<the stack's password>';
CREATE DATABASE kagi OWNER kumi;
\c kagi
CREATE SCHEMA casdoor AUTHORIZATION kagi_engine;
SQL
```

and start Kagi with `dbName=kagi` and
`dataSourceName=user=kagi_engine password=<the stack's password> host=localhost port=<port> sslmode=disable dbname=kagi search_path=casdoor`
in place of the `casdoor` database and the `postgres` user.
