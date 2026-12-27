import settings from './settings.json' with { type: 'json' };

// Make an SLH-DSA key pair. ES module, await import inside the function. The name from a JSON file of the project.
export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(settings.signature);
}
