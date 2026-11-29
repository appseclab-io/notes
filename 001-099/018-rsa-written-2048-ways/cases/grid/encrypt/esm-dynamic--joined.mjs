// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. The name as two strings joined with +.
export async function run({ publicKey, secret }) {
  const crypto = await import('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha' + '256' }, secret);
}
