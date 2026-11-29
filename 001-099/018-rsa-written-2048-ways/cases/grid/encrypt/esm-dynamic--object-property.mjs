// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. The name in a property of an object of the file.
const settings = { oaepHash: 'sha256' };

export async function run({ publicKey, secret }) {
  const crypto = await import('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}
