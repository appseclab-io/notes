// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. The name in a template literal with a constant inside.
export async function run({ publicKey, secret }) {
  const crypto = await import('node:crypto');
  const bits = 256;
  return crypto.publicEncrypt({ key: publicKey, oaepHash: `sha${bits}` }, secret);
}
