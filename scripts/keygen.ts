// Prints a new Ed25519 signing key as JWK for the SIGNING_JWK Cloudflare secret.
// Run locally, paste straight into the dashboard, never commit it.
const k = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
console.log(JSON.stringify(await crypto.subtle.exportKey('jwk', k.privateKey)));
