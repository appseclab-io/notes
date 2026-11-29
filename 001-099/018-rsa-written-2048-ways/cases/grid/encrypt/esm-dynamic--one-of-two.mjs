// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. One of two names, both RSA.
export async function run({ publicKey, secret }, other) {
  const crypto = await import('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: other ? 'sha512' : 'sha256' }, secret);
}
