// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, await import inside the function. The name as two strings joined with +.
export async function run({ privateKey, data }) {
  const crypto = await import('node:crypto');
  return crypto.createSign('RSA-' + 'SHA256').update(data).sign(privateKey);
}
