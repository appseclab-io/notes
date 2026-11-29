// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. The name in a parameter with a default value.
export async function run({ publicKey, secret }, hash = 'sha256') {
  const crypto = await import('node:crypto');
  return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}
