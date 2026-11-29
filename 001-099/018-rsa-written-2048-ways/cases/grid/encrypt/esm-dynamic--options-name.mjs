// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. The options under a name.
export async function run({ publicKey, secret }) {
  const crypto = await import('node:crypto');
  const options = { key: publicKey, oaepHash: 'sha256' };
  return crypto.publicEncrypt(options, secret);
}
