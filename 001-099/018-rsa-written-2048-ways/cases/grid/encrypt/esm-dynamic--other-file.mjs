import settings from './settings.mjs';

// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. The name from another file of the project.
export async function run({ publicKey, secret }) {
  const crypto = await import('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}
