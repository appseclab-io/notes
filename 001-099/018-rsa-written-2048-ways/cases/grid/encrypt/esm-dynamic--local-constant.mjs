// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. The name in a constant inside the function.
export async function run({ publicKey, secret }) {
  const crypto = await import('node:crypto');
  const hash = 'sha256';
  return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}
