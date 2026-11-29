// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. The name in a variable set on another line.
export async function run({ publicKey, secret }) {
  const crypto = await import('node:crypto');
  let hash;
  hash = 'sha256';
  return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}
