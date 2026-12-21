// Bindings and secrets configured in the Cloudflare Pages project.
export interface Env {
  DB: D1Database;
  /** Discord application public key (hex), used to verify interaction requests. */
  DISCORD_PUBLIC_KEY?: string;
  /** Discord application id. */
  DISCORD_APP_ID?: string;
  /** Bot token. Secret. Only used server-side to read audit logs and register commands. */
  DISCORD_BOT_TOKEN?: string;
  /** Ed25519 private key as JWK JSON. Secret. Signs checkpoints. */
  SIGNING_JWK?: string;
  /** Secret for the cron trigger, admin calls and export links (separate derived keys). */
  ADMIN_SECRET?: string;
}

export const LIMITS = {
  /** Guilds processed per cron run (Cloudflare free: 50 subrequests per invocation). */
  guildsPerRun: 10,
  /** Audit log pages (100 entries each) per guild per run. */
  pagesPerGuild: 3,
  /** Max entries a /verify or export loads. */
  maxEntries: 20_000,
  /** Export link lifetime. */
  exportSeconds: 15 * 60,
  /** Reason text cap. */
  reasonMax: 512,
  /** Consecutive fetch failures before a guild is paused (bot removed / lost permission). */
  maxFailures: 12,
};
