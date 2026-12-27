// Make an SLH-DSA key pair. ES module, await import inside the function. The name looked up in an object of the file, by its NIST category.
const SIGNATURE_BY_CATEGORY = { 1: 'slh-dsa-shake-128s', 3: 'slh-dsa-shake-192s', 5: 'slh-dsa-shake-256s' };

export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(SIGNATURE_BY_CATEGORY[3]);
}
