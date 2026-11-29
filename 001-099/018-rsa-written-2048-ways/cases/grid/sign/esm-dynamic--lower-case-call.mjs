// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, await import inside the function. The name turned to lower case in the call.
export async function run({ privateKey, data }) {
  const crypto = await import('node:crypto');
  return crypto.createSign('RSA-SHA256'.toLowerCase()).update(data).sign(privateKey);
}
