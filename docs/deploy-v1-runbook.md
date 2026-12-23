# Deploy Runbook — Menshun PAM v1.0.0 (run on the VM)

Updates an **already-installed** Menshun VM (set up earlier with `make init`) to
the `v1.0.0` release. Run these as the deploy user on the Azure VM.

> ⚠️ **Before anything:** do NOT regenerate `FIELD_ENCRYPTION_KEY`. It must stay
> exactly as it already is in the VM's `.env` — a new key makes every stored
> vault password unrecoverable. This update does not touch it.

## 0. Preconditions (one-time, should already be true)
- Menshun was installed on this VM via `make init` (so `.env`, Docker, and the
  clone all exist).
- Your user is in the `docker` group (`groups | grep docker`).
- You can reach GitHub from the VM.

## 1. Go to the repo
```bash
cd ~/MenshunV2        # or wherever the repo lives on the VM
```

## 2. Back up the database first
```bash
make db-backup        # snapshot before migrations run
```

## 3. Get v1.0.0
```bash
git fetch origin --tags
git checkout v1.0.0   # pin to the tagged release
# (or, to stay on the branch tip: git pull origin main)
```

## 4. Deploy
```bash
make deploy
```
`make deploy` will: stop containers → build images → **run migrations**
(0011–0016 included) → collectstatic → start all services → print `make status`.

## 5. Verify
```bash
make status                      # all containers healthy (web, celery, celery-beat, db, redis, nginx)
make logs                        # tail if anything looks off
curl -k https://localhost/login/ # or hit the site in a browser
```
Then log in and spot-check: Vaults page loads, create a vault, Collections page
loads, Users page shows the redesigned Add/Edit screens, Cloud Admins shows no
phantom entries.

## Rollback (if the deploy misbehaves)
```bash
# restore the DB snapshot taken in step 2, then redeploy the previous version:
make db-restore                  # follow the prompt for the backup file
git checkout <previous-commit-or-tag>
make deploy
```

## Notes
- First deploy on a brand-new VM instead uses `make init` (interactive), not this
  runbook. `make purge` → `make init` is the clean-slate path.
- Postgres data persists at `~/opt/menshun/data/postgres`; SSL certs at
  `~/opt/menshun/ssl/`.
- Known migrations in v1.0.0 beyond the prior install: `0011` (seed credential
  types), `0012`/`0013` (vault model + backfill), `0014` (collections + user org
  attrs), `0015` (vault FK required), `0016` (audit action choices), `0017` (API Browser per-user flag).
