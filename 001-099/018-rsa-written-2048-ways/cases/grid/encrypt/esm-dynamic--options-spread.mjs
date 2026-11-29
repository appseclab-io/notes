// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. The options spread from defaults.
const BASE = { oaepHash: 'sha256' };

export async function run({ publicKey, secret }) {
  const crypto = await import('node:crypto');
  return crypto.publicEncrypt({ ...BASE, key: publicKey }, secret);
}
