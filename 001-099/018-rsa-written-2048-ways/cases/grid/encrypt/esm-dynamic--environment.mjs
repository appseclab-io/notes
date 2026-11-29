// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. The name from an environment variable, with a default.
export async function run({ publicKey, secret }) {
  const crypto = await import('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: process.env.OAEP_HASH || 'sha256' }, secret);
}
