// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, await import inside the function. The name in a constant inside the function.
export async function run({ privateKey, data }) {
  const crypto = await import('node:crypto');
  const algorithm = 'RSA-SHA256';
  return crypto.createSign(algorithm).update(data).sign(privateKey);
}
