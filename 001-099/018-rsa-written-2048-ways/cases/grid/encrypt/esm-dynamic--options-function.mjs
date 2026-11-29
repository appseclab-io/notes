// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. The options returned by a function.
function sealOptions(key) {
  return { key, oaepHash: 'sha256' };
}

export async function run({ publicKey, secret }) {
  const crypto = await import('node:crypto');
  return crypto.publicEncrypt(sealOptions(publicKey), secret);
}
