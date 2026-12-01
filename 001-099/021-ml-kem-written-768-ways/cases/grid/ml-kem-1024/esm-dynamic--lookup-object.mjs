// Make an ML-KEM key pair. ES module, await import inside the function. The name looked up in an object of the file, by its NIST category.
const KEM_BY_CATEGORY = { 1: 'ml-kem-512', 3: 'ml-kem-768', 5: 'ml-kem-1024' };

export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(KEM_BY_CATEGORY[5]);
}
