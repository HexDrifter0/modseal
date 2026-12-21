# Architecture (repo map)

One-page map so a new contributor (human or AI) understands Modseal at first read.

## What it is
Tamper-evident Discord moderation logs. A bot pulls moderation actions from the audit log, appends them to a per-guild SHA-256 hash chain, and signs checkpoints with Ed25519. Anyone can verify an export in the browser against the site's pinned public key.

## Runtime pieces
| Piece | Where | Hosting |
|---|---|---|
| Verifier website (vanilla TS + Vite) | `index.html`, `src/main.ts` | Cloudflare Pages project `modseal` |
| API | `functions/api/*.ts` → `server/*` | Cloudflare Pages Functions |
| Database | `schema.sql` (apply once) | Cloudflare D1, binding `DB` |
| Scheduler | `.github/workflows/seal.yml` (every 10 min) | GitHub Actions, POSTs `/api/cron` with `x-modseal-key` |
| Discord app "Modseal" | slash commands via the interactions endpoint | Discord (only permission: View Audit Log) |

## Folder map
- `src/chain.ts`: **the rules**, shared by server and browser: canonical JSON, entry hash (covers every field plus `prev`), genesis, checkpoint message, `verifyExport()`. Changing it changes the format (`modseal-export/1`).
- `src/main.ts`: verifier UI (dropzone, clean and tampered demos). It pins the site key from `/api/pubkey` and never trusts a key inside the file.
- `functions/api/interactions.ts` → `server/interactions.ts`: verifies the Discord signature, blocks replays (`seen` table), handles `/modseal enable | disable [purge] | status | verify | export`.
- `functions/api/cron.ts` → `server/core.ts#runCron`: for each enabled guild, `fetchAuditAfter` → `toFact` (minimal fields) → `ingestGuild` appends entries → signs a checkpoint.
- `functions/api/export.ts`: serves an export behind a 15-min HMAC-signed link (`server/util.ts#signExportLink`).
- `functions/api/pubkey.ts`: public Ed25519 key. `functions/api/admin/register.ts`: registers commands (admin secret). `_middleware.ts`: JSON errors, never stack traces.
- `server/discord.ts`: Discord API client, audit action map (`ACTIONS`, incl. 33 → ROLE_REORDER), permission checks, command definitions.
- `server/env.ts`: bindings, secrets and `LIMITS` (guilds per cron run, sized for the free plan's 50 subrequests).
- `scripts/keygen.ts`, `scripts/derive.ts`: generate the signing JWK and derived secrets locally.
- `test/`: Vitest with in-memory SQLite. Covers edits (even with recomputed hashes), deletions, inserts, reordering, truncation, forged or stripped signatures, a foreign key, replay, and purge/disable races.

## Data model (`schema.sql`)
`guilds` (enabled, `after_id` cursor, `seq`, `head`, `gen` counter) · `entries` (guild, seq, audit id, canonical body) · `checkpoints` (signed heads) · `seen` (interaction ids handled, 5-min replay window).

## Main data flow
Mod action in Discord → audit log → cron pulls entries after `after_id` → each entry gets `prev = head`, `hash = H(entry)` → stored → checkpoint `{guild, seq, head, time}` signed → `/modseal verify` recomputes the chain → `/modseal export` gives a link → the browser re-verifies with the pinned key.

## Security boundaries
- Data minimisation (RGPD): ids, action type, the mod's reason, and the names (not values) of changed fields. Never message content. Opt-in per guild; `disable purge` deletes everything.
- The `gen` counter is bumped on enable/disable, so a stale cron run can't write after purge or disable.
- Secrets (Pages): `DISCORD_BOT_TOKEN`, `SIGNING_JWK`, `ADMIN_SECRET` (the cron, admin and export keys are derived from it), plus `DISCORD_PUBLIC_KEY` and `DISCORD_APP_ID`. GitHub secret: `MODSEAL_CRON_KEY`.

## Run / test / deploy
```sh
npm ci
npm run check        # typecheck (app, worker, tests) + vitest + build
npm run dev
```
CI: `ci.yml`, `codeql.yml`. Deploy: Cloudflare Pages from `main`. Apply `schema.sql` to D1 once.

## Limits (documented, not solved)
It can't prove moderation was fair, can't stop a rollback to an older export, has no key rotation/versioning yet, and exports aren't paginated (about 20k entries max).
