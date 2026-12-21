# Aegivion Staging Migration Procedure (`b0014` – `b0016`)

## 1. Prerequisites
- **Direct Connection Only:** Use the direct PostgreSQL connection string for `aegivion_migrator` (never route Alembic DDL through PgBouncer transaction-pooling `:6543`).
- **Pre-Migration Backup:** Take a verified snapshot / `pg_dump` backup of the staging database before running any migration.
- **Required Runtime Roles:** Ensure `aegivion_app` (`NOSUPERUSER NOBYPASSRLS NOINHERIT`) and `aegivion_system` (`NOSUPERUSER NOBYPASSRLS NOINHERIT`) exist, and that neither owns any application tables.

## 2. Pre-Migration Checks
```bash
alembic current
alembic heads
```
Confirm a single linear head: `b0016_protect_legacy_unscoped`.

## 3. Execute Upgrade
```bash
alembic upgrade head
alembic current
```
Verify `alembic current` reports `b0016_protect_legacy_unscoped (head)`.

## 4. Post-Migration Role & RLS Verification
1. Verify `aegivion_rls_bypass` is `NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS` and has **only** `aegivion_system` as a member (`NOINHERIT`).
2. Grant least-privilege permissions:
   - `GRANT USAGE ON SCHEMA public TO aegivion_app, aegivion_system;`
   - `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO aegivion_app, aegivion_system;`
   - `GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO aegivion_app, aegivion_system;`
   - `GRANT EXECUTE ON FUNCTION aegivion_current_org_id(), aegivion_is_rls_bypass() TO aegivion_app, aegivion_system, aegivion_rls_bypass;`
3. Verify `48/49` `public` tables have `relrowsecurity = true` and `relforcerowsecurity = true` (`alembic_version` is the sole intentional exception).
4. Verify `DATABASE_URL` uses `aegivion_app` and `PRIVILEGED_DATABASE_URL` uses `aegivion_system` in staging environment variables.

## 5. Recovery & Downgrade Limitations
- `b0016 -> b0015` and `b0015 -> b0014` are non-destructive (drop policies / disable RLS only).
- `b0014 -> b0013` drops `aegivion_rls_bypass` and helper functions `aegivion_current_org_id()` / `aegivion_is_rls_bypass()`; prefer restoring from the pre-migration backup rather than downgrading past `b0014`.
