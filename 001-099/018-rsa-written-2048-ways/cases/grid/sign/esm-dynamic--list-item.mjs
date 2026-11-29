// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, await import inside the function. The name as the first item of a list.
const ALLOWED = ['RSA-SHA256', 'RSA-SHA512'];

export async function run({ privateKey, data }) {
  const crypto = await import('node:crypto');
  return crypto.createSign(ALLOWED[0]).update(data).sign(privateKey);
}
