// Make an SLH-DSA key pair. ES module, await import inside the function. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-shake-128s', 'slh-dsa-shake-192s', 'slh-dsa-shake-256s'];

export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(SIGNATURES[2]);
}
