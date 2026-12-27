import settings from './settings.mjs';

// Make an SLH-DSA key pair. ES module, await import inside the function. The name from another module of the project.
export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(settings.signature);
}
