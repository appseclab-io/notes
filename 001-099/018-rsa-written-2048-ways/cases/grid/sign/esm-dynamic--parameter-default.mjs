// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, await import inside the function. The name in a parameter with a default value.
export async function run({ privateKey, data }, algorithm = 'RSA-SHA256') {
  const crypto = await import('node:crypto');
  return crypto.createSign(algorithm).update(data).sign(privateKey);
}
