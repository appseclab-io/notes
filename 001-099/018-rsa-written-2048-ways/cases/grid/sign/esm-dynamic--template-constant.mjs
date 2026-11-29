// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, await import inside the function. The name in a template literal with a constant inside.
export async function run({ privateKey, data }) {
  const crypto = await import('node:crypto');
  const bits = 256;
  return crypto.createSign(`RSA-SHA${bits}`).update(data).sign(privateKey);
}
