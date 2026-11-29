import settings from './settings.mjs';

// Make an RSA key pair of 3,072 bits. ES module, await import inside the function. The name from another file of the project.
export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}
