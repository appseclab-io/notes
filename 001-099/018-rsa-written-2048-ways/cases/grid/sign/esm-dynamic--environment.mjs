// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, await import inside the function. The name from an environment variable, with a default.
export async function run({ privateKey, data }) {
  const crypto = await import('node:crypto');
  return crypto.createSign(process.env.SIGNATURE || 'RSA-SHA256').update(data).sign(privateKey);
}
