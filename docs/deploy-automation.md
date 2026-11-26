# Project: Automated Deploy on Push (GitHub Actions → Remote Server)

**Status:** Design / proposal · **Date:** 2026-11-26 · **Owner:** Ryan Wright

## What this project is

Make pushing to `main` on GitHub automatically update the running Menshun PAM
server — no manual SSH, no manual `make deploy`. A developer merges/pushes a
change; a GitHub Actions pipeline tests it and, if green, deploys it to the
Ubuntu/Azure VM. **End result: the server is running the new code within a few
minutes of the push.**

## Goal / end result

- One trigger: a push to `main`.
- Automatic: CI runs → on success, the VM pulls the change and redeploys.
- Safe: a push that fails tests never reaches the server.
- Visible: the deploy result (success/failure) shows in the GitHub Actions tab.

## The workflow

```mermaid
flowchart LR
    A[Developer pushes to main] --> B[GitHub Actions: CI job<br/>tests + django check]
    B -->|pass| C[Deploy job<br/>SSH into the VM]
    B -->|fail| X[Stop — server untouched<br/>failure shown in Actions]
    C --> D[git pull on the server<br/>in the repo directory]
    D --> E[make deploy<br/>build · migrate · collectstatic · restart]
    E --> F[Health check<br/>containers up / HTTPS responds]
    F --> G[Server updated ✅]
```

**Step by step**
1. **Push to `main`** (directly or via merged PR).
2. **CI job** (already exists: `.github/workflows/ci.yml`) runs pytest + `manage.py check` against postgres:15 / redis:7.
3. **Deploy job** (new, runs only if CI passes) opens an SSH session to the VM using a deploy key stored as a GitHub secret.
4. On the VM, in the repo directory: `git pull` the latest `main`.
5. Run **`make deploy`** — the existing one-touch update path: stop containers → build images → `manage.py migrate` → `collectstatic` → start services → `make status`.
6. **Health check**: confirm containers are healthy / the site responds; fail the job loudly if not.
7. **Done** — the VM is running the pushed code.

## What it needs (prerequisites)

| Item | Why |
|---|---|
| A deploy SSH key (private key as GitHub secret, public key on the VM) | Lets Actions log into the VM non-interactively |
| GitHub secrets: `DEPLOY_HOST`, `DEPLOY_USER`, `DEPLOY_SSH_KEY`, (optional) `DEPLOY_PATH` | Connection details, kept out of the repo |
| The VM already set up via `make init` | `make deploy` requires an existing `.env`, Docker, and the clone |
| `FIELD_ENCRYPTION_KEY` and DB data persisted on the VM | Deploys must never regenerate the key or wipe `~/opt/menshun/data` |
| Firewall allows SSH from GitHub runners (or a self-hosted runner on the VM) | Network path for the deploy step |

## Safety / rollback

- Deploy runs **only after CI passes** — broken code doesn't ship.
- `make deploy` runs migrations; keep DB backups (`make db-backup`) before deploys.
- Rollback = push a revert (re-triggers the pipeline) or SSH in and `git checkout <prev>` + `make deploy`.
- Secrets live in GitHub Actions secrets, never in the repo.

## Open decisions (confirm before building)

1. **Trigger scope:** every push to `main`, or only tagged releases / manual approval (`workflow_dispatch` / environment protection)?
2. **Runner:** GitHub-hosted runner that SSHes in (needs the VM reachable from the internet on SSH), **or** a self-hosted runner on the VM (no inbound SSH needed — often simpler/safer for a private VM).
3. **Migrations:** auto-run on every deploy (current `make deploy` behavior) — acceptable, or gate destructive migrations behind manual approval?
4. **Downtime:** `make deploy` briefly stops containers — is a short blip OK, or do we want zero-downtime later?

## Next step

Once the decisions above are set, implement `.github/workflows/deploy.yml` (a
`deploy` job `needs: test`, gated to `main`, using an SSH action to run
`git pull && make deploy` on the VM) and add the secrets. This doc is the plan;
the workflow file is the build.
