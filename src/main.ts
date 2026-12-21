import '@fontsource-variable/archivo';
import '@fontsource/ibm-plex-mono/400.css';
import './style.css';
import {
  b64url,
  checkpointMessage,
  entryHash,
  FORMAT,
  genesis,
  verifyExport,
  type Checkpoint,
  type Entry,
  type ExportFile,
  type Problem,
  type VerifyResult,
} from './chain';

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const result = $<HTMLDivElement>('result');
const list = $<HTMLOListElement>('entries');
const keyline = $<HTMLSpanElement>('keyline');
const MAX_BYTES = 20 * 1024 * 1024;

let pinnedKey: string | null = null;

async function loadKey() {
  try {
    const r = await fetch('/api/pubkey');
    if (!r.ok) throw new Error();
    const body = (await r.json()) as { key?: string; app_id?: string | null };
    if (typeof body.key === 'string') {
      pinnedKey = body.key;
      keyline.textContent = `Signing key: ${body.key.slice(0, 12)}…`;
      keyline.title = body.key;
    }
    if (body.app_id && /^\d+$/.test(body.app_id)) {
      const a = $<HTMLAnchorElement>('invite');
      a.href = `https://discord.com/oauth2/authorize?client_id=${body.app_id}&permissions=128&integration_type=0&scope=bot+applications.commands`;
      a.rel = 'noopener';
    }
  } catch {
    keyline.textContent = 'Signing key: unavailable right now';
  }
}

function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function problemText(p: Problem): string {
  switch (p.kind) {
    case 'format':
      return `Malformed data: ${p.detail}.`;
    case 'seq':
      return `Entry #${p.expected} has number ${p.seq}: something was removed or moved.`;
    case 'guild':
      return `Entry #${p.seq} belongs to another server.`;
    case 'link':
      return `Entry #${p.seq} doesn’t point to the entry before it: removed, inserted or reordered.`;
    case 'hash':
      return `Entry #${p.seq} was changed after it was written.`;
    case 'sig':
      return `The seal at #${p.seq} has an invalid signature.`;
    case 'head':
      return `The seal at #${p.seq} signed a different history than this file: the chain was rewritten.`;
    case 'missing':
      return `A seal covers #${p.seq}, but the file stops at #${p.have}: entries were cut off.`;
    case 'key':
      return 'This file claims a different signing key than modseal.pages.dev uses.';
  }
}

function render(file: ExportFile | null, r: VerifyResult, demo: boolean) {
  result.hidden = false;
  result.replaceChildren();
  const partial = r.ok && !r.sealed;
  result.className = 'result ' + (r.sealed ? 'ok' : partial ? 'warn' : 'bad');
  const head = el('p', 'verdict', r.sealed ? 'Seal intact' : partial ? 'Chain intact, not fully sealed' : 'Seal broken');
  const sub = el(
    'p',
    'muted',
    r.ok
      ? `${r.entries} actions, ${r.validCheckpoints} valid signatures, signed up to #${r.lastSignedSeq}.` +
          (r.unsignedTail ? ` ${r.unsignedTail} newest not signed: they can’t be proven yet.` : '')
      : `${r.problems.length} problem${r.problems.length === 1 ? '' : 's'} found` + (r.firstBad !== null ? `, starting at #${r.firstBad}.` : '.'),
  );
  result.append(head, sub);
  if (demo) result.append(el('p', 'muted small', 'Demo log made in your browser with a throwaway key.'));
  // A rewritten chain only shows up at the seals: the edit is somewhere after the last good seal.
  const heads = r.problems.filter((p): p is Extract<Problem, { kind: 'head' }> => p.kind === 'head').map((p) => p.seq);
  const firstHead = heads.length ? Math.min(...heads) : null;
  const lastGood = firstHead !== null && r.lastSignedSeq < firstHead ? r.lastSignedSeq : 0;
  if (firstHead !== null) result.append(el('p', 'range', `Changed somewhere in #${lastGood + 1}–#${firstHead}. Everything from there on can’t be trusted.`));
  if (!r.ok) {
    const ul = el('ul', 'problems');
    for (const p of r.problems.slice(0, 12)) ul.append(el('li', '', problemText(p)));
    if (r.problems.length > 12 || r.truncated) ul.append(el('li', 'muted', `…and more.`));
    result.append(ul);
  }

  list.replaceChildren();
  if (!file || !Array.isArray(file.entries)) {
    list.hidden = true;
    return;
  }
  const bad = new Set<number>();
  for (const p of r.problems) if ('seq' in p && typeof p.seq === 'number') bad.add('expected' in p ? p.expected : p.seq);
  const shown = file.entries.slice(-50).reverse();
  for (const e of shown) {
    if (!e || typeof e !== 'object') continue;
    const suspect = firstHead !== null && e.seq > lastGood;
    const li = el('li', bad.has(e.seq) && firstHead === null ? 'broken' : suspect ? (e.seq <= firstHead ? 'broken' : 'suspect') : bad.has(e.seq) ? 'broken' : '');
    li.append(el('span', 'seq', `#${e.seq}`), el('span', 'act', String(e.an ?? '?')));
    const who = el('span', 'who mono', `${short(e.actor)} → ${short(e.target)}`);
    li.append(who);
    if (e.reason) li.append(el('span', 'why', String(e.reason)));
    li.append(el('time', 'when muted', fmt(e.ts)));
    list.append(li);
  }
  if (file.entries.length > 50) list.append(el('li', 'muted', `Showing the newest 50 of ${file.entries.length}.`));
  list.hidden = false;
}

const short = (id: unknown) => (typeof id === 'string' ? (id.length > 8 ? '…' + id.slice(-6) : id) : '—');
function fmt(ts: unknown) {
  const d = new Date(String(ts));
  return isNaN(d.getTime()) ? '' : d.toLocaleString();
}

const fail = (detail: string): VerifyResult => ({
  ok: false, sealed: false, entries: 0, checkpoints: 0, validCheckpoints: 0, lastSignedSeq: 0, unsignedTail: 0, firstBad: null,
  problems: [{ kind: 'format', detail }],
});

async function check(text: string) {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    render(null, fail('not JSON'), false);
    return;
  }
  if (pinnedKey === null) await loadKey();
  if (pinnedKey === null) {
    // Never fall back to the key inside the file: anyone can sign a fake log with their own key.
    render(null, fail('couldn’t load modseal.pages.dev’s signing key, try again'), false);
    return;
  }
  render(data as ExportFile, await verifyExport(data, pinnedKey), false);
}

async function handleFile(f: File | undefined) {
  if (!f) return;
  if (f.size > MAX_BYTES) {
    render(null, fail('file over 20 MB'), false);
    return;
  }
  await check(await f.text());
}

const DEMO = [
  ['MEMBER_BAN_ADD', 22, 'raid bot, mass pings'],
  ['MEMBER_UPDATE', 24, 'timeout 1h: slurs in #general'],
  ['CHANNEL_DELETE', 12, null],
  ['MEMBER_KICK', 20, 'alt account'],
  ['MEMBER_ROLE_UPDATE', 25, null],
  ['MEMBER_BAN_REMOVE', 23, 'appeal accepted'],
] as const;

async function demo(tamper: boolean) {
  const g = '1100000000000000000';
  const k = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const pub = b64url(await crypto.subtle.exportKey('raw', k.publicKey));
  const entries: Entry[] = [];
  const checkpoints: Checkpoint[] = [];
  let prev = await genesis(g);
  const t0 = Date.now() - 6 * 3600_000;
  for (let i = 0; i < DEMO.length; i++) {
    const [an, at, reason] = DEMO[i]!;
    const base = {
      v: 1 as const, g, seq: i + 1, aid: String(1300000000000000000n + BigInt(i)), at, an,
      actor: '700000000000000' + (i % 2 ? '042' : '017'), target: '800000000000000' + String(100 + i),
      reason, changes: at === 24 ? ['communication_disabled_until'] : at === 25 ? ['$add'] : [],
      ts: new Date(t0 + i * 2400_000).toISOString(), prev,
    };
    const e: Entry = { ...base, hash: await entryHash(base) };
    entries.push(e);
    prev = e.hash;
    if ((i + 1) % 2 === 0) {
      const c = { g, seq: i + 1, head: e.hash, ts: base.ts };
      checkpoints.push({ ...c, sig: b64url(await crypto.subtle.sign('Ed25519', k.privateKey, checkpointMessage(c))) });
    }
  }
  if (tamper) {
    // A mod quietly rewrites why they banned someone, and even fixes the hashes after it.
    entries[0]!.reason = 'spam';
    let p = await genesis(g);
    for (const e of entries) {
      e.prev = p;
      e.hash = await entryHash(e);
      p = e.hash;
    }
  }
  const file: ExportFile = { format: FORMAT, guild_id: g, generated_at: new Date().toISOString(), public_key: pub, entries, checkpoints };
  render(file, await verifyExport(file, pub), true);
  result.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'nearest' });
}

const input = $<HTMLInputElement>('file');
const drop = $<HTMLLabelElement>('drop');
input.addEventListener('change', () => void handleFile(input.files?.[0]));
drop.addEventListener('dragover', (e) => {
  e.preventDefault();
  drop.classList.add('over');
});
drop.addEventListener('dragleave', () => drop.classList.remove('over'));
drop.addEventListener('drop', (e) => {
  e.preventDefault();
  drop.classList.remove('over');
  void handleFile(e.dataTransfer?.files?.[0]);
});
$('demo-ok').addEventListener('click', () => void demo(false));
$('demo-bad').addEventListener('click', () => void demo(true));
void loadKey();
