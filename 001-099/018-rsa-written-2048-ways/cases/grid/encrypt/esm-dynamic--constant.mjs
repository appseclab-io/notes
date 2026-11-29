// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. The name in a constant of the file.
const OAEP_HASH = 'sha256';

export async function run({ publicKey, secret }) {
  const crypto = await import('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: OAEP_HASH }, secret);
}
