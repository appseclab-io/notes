// Make an SLH-DSA key pair. ES module, await import inside the function. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-sha2-128f', 'slh-dsa-sha2-192f', 'slh-dsa-sha2-256f'];

export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(SIGNATURES[0]);
}
