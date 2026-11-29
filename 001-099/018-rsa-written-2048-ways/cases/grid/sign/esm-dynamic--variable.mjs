// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, await import inside the function. The name in a variable set on another line.
export async function run({ privateKey, data }) {
  const crypto = await import('node:crypto');
  let algorithm;
  algorithm = 'RSA-SHA256';
  return crypto.createSign(algorithm).update(data).sign(privateKey);
}
