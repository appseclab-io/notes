// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, await import inside the function. One of two names, both RSA.
export async function run({ privateKey, data }, other) {
  const crypto = await import('node:crypto');
  return crypto.createSign(other ? 'RSA-SHA512' : 'RSA-SHA256').update(data).sign(privateKey);
}
