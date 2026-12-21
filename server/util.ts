import { b64url, fromB64url } from '../src/chain';

const enc = new TextEncoder();

export function json(data: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extra },
  });
}

/** Constant-time string compare. */
export function safeEqual(a: string, b: string): boolean {
  const x = enc.encode(a);
  const y = enc.encode(b);
  let diff = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

async function hmacKey(secret: string, label: string): Promise<CryptoKey> {
  // Derive a separate key per purpose from the one admin secret.
  const base = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const derived = await crypto.subtle.sign('HMAC', base, enc.encode('modseal:' + label));
  return crypto.subtle.importKey('raw', derived, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

export async function derivedSecret(secret: string, label: string): Promise<string> {
  const k = await hmacKey(secret, label);
  return b64url(await crypto.subtle.sign('HMAC', k, enc.encode('token')));
}

export async function signExportLink(secret: string, guildId: string, exp: number): Promise<string> {
  const k = await hmacKey(secret, 'export');
  return b64url(await crypto.subtle.sign('HMAC', k, enc.encode(`${guildId}|${exp}`)));
}

export async function checkExportLink(secret: string, guildId: string, exp: number, sig: string): Promise<boolean> {
  try {
    const k = await hmacKey(secret, 'export');
    return await crypto.subtle.verify('HMAC', k, fromB64url(sig), enc.encode(`${guildId}|${exp}`));
  } catch {
    return false;
  }
}

/** Accept the admin secret only through a header, compared in constant time. */
export async function isAdmin(req: Request, secret: string | undefined, label: string): Promise<boolean> {
  if (!secret || secret.length < 32) return false;
  const got = req.headers.get('x-modseal-key') ?? '';
  return safeEqual(got, await derivedSecret(secret, label));
}
