// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, await import inside the function. The name in a constant of the file.
const SIGNATURE = 'RSA-SHA256';

export async function run({ privateKey, data }) {
  const crypto = await import('node:crypto');
  return crypto.createSign(SIGNATURE).update(data).sign(privateKey);
}
