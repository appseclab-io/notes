// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. The control: written in the call.
export async function run({ publicKey, secret }) {
  const crypto = await import('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}
