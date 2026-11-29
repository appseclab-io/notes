import settings from './settings.json' with { type: 'json' };

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, await import inside the function. The name from a JSON file of the project.
export async function run({ privateKey, data }) {
  const crypto = await import('node:crypto');
  return crypto.createSign(settings.signature).update(data).sign(privateKey);
}
