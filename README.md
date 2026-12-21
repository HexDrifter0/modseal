# Modseal

**Moderation logs you can prove.** A Discord bot that records moderation actions into a hash chain, signs a checkpoint every few minutes with Ed25519, and a web verifier that checks an export in your browser.

Live verifier: https://modseal.pages.dev

> This is audit logging with proof, not a new idea. Hash-chained and signed logs are old tech (Certificate Transparency, git, append-only audit logs). Modseal applies it to Discord moderation and keeps it free and small.

## Why

Mod logs are usually a channel or a database that whoever runs the bot can quietly edit. When there's a dispute ("that ban never had a reason", "someone deleted the entry"), nobody can prove anything. Modseal makes changes after the fact detectable.

## How it works

1. **Ingest.** Every 10 minutes a scheduled GitHub Action calls `/api/cron`. For each opted-in server, the bot reads new entries from the Discord audit log (only permission: *View Audit Log*).
2. **Chain.** Each entry stores `prev` = the hash of the entry before it, and `hash` = SHA-256 of its canonical JSON (sorted keys). The first entry points to `sha256("modseal-genesis:" + guild_id)`.
3. **Seal.** After each batch, the head `{guild, seq, head, ts}` is signed with Ed25519. Entries, checkpoint and head update are written in one D1 batch (a transaction). The `(guild, seq)` key stops two runs from forking the chain.
4. **Verify.** `/modseal verify` rechecks everything. `/modseal export` gives a 15-minute HMAC-signed download link; drop the file on the site and it's checked locally against the public key from `/api/pubkey`.

## What it detects

| Attack | Detected by |
| --- | --- |
| Edit an entry | hash mismatch |
| Edit an entry and recompute every hash after it | signed checkpoint no longer matches the head |
| Delete / insert / reorder entries | broken `prev` link, wrong `seq` |
| Cut entries off the end | a valid checkpoint covers a `seq` past the end |
| Re-sign with your own key | verifier pins the site's public key |
| Forge a Discord interaction | Ed25519 request signature, 5 min window, each interaction id runs once |
| Disable/purge while a sync is running | every write is gated on the guild's generation counter |
| Strip all signatures | verifier reports *not fully sealed*, never *intact* |

## Threat model and limits

- It proves the log **wasn't changed after it was sealed**. It does not prove a moderation decision was fair.
- It only sees what the Discord audit log shows, and only from `/modseal enable` onwards (Discord keeps audit logs 45 days).
- Entries between the last checkpoint and an export are reported as *not signed yet*, not as valid.
- The operator holds the signing key. Whoever holds the key could rewrite the whole chain and re-sign it. That's why checkpoints are worth copying elsewhere (for example a server's own exports kept over time): an old export with a valid signature contradicts a rewritten chain. Publishing checkpoints to an external transparency log is the next step.
- **Rollback.** An old export that ends at an earlier seal still verifies. If you need to prove "nothing after X", compare with the latest export or `/modseal status` head you saw.
- **One signing key.** Checkpoints don't carry a key id yet, so rotating `SIGNING_JWK` would make older seals fail. Key versioning is on the roadmap.
- **Big servers.** Exports and `/modseal verify` cover the first 20,000 entries; paginated exports are the next step.
- Not a backup: if the database is deleted, the log is gone (but nothing fake can be passed off as real).

## Reviews

The code was reviewed by DeepSeek and ChatGPT acting as security reviewers. Their findings (verifier trusting a file's own key, unsigned logs shown as OK, purge/disable races, interaction replay, unbounded inputs) were fixed, each with a test.

## Privacy (RGPD / GDPR)

- **Opt-in per server.** Nothing is stored until someone with *Manage Server* runs `/modseal enable`.
- **Data minimisation.** Stored: Discord ids (server, moderator, target), action type, the reason the moderator typed (max 512 chars), and the **names** of changed fields. Never message content, never old/new values, no usernames, no IPs.
- **Retention.** Kept while the server uses Modseal. `/modseal disable purge:true` deletes every row for that server right away. If the bot loses access for a long time, recording pauses.
- **No analytics, cookies or trackers** on the site. The verifier reads files locally.
- The server that enables Modseal decides what's logged (data controller for its community). To ask about data concerning you, contact that server's staff or open an issue here.

## Commands

| Command | Who |
| --- | --- |
| `/modseal enable` | Manage Server |
| `/modseal disable [purge]` | Manage Server |
| `/modseal status` | View Audit Log |
| `/modseal verify` | View Audit Log |
| `/modseal export` | Manage Server |

## Stack

TypeScript, Vite, Cloudflare Pages Functions + D1 (free tier), Web Crypto (Ed25519, SHA-256, HMAC). No runtime dependencies besides two font packages. Tests: Vitest with an in-memory SQLite stand-in for D1.

## Self-hosting

1. `npm ci && npm run check`
2. Create a D1 database `modseal` and run `schema.sql` in its console.
3. Create a Cloudflare Pages project from this repo (build `npm run build`, output `dist`) and bind the database as `DB` in Settings → Bindings.
4. Create a Discord application. Set vars `DISCORD_APP_ID`, `DISCORD_PUBLIC_KEY` and secrets `DISCORD_BOT_TOKEN`, `SIGNING_JWK` (`npx tsx scripts/keygen.ts`), `ADMIN_SECRET` (32+ random chars).
5. Interactions endpoint URL: `https://<your-site>/api/interactions`.
6. `ADMIN_SECRET=... npx tsx scripts/derive.ts` prints the cron and admin keys. Register commands: `curl -X POST -H "x-modseal-key: <admin>" https://<your-site>/api/admin/register`. Save the cron key as the repo secret `MODSEAL_CRON_KEY`.

## License

MIT
