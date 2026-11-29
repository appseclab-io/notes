// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, await import inside the function. The name in a property of a frozen object.
const settings = Object.freeze({ signature: 'RSA-SHA256' });

export async function run({ privateKey, data }) {
  const crypto = await import('node:crypto');
  return crypto.createSign(settings.signature).update(data).sign(privateKey);
}
