// Make an ML-KEM key pair. ES module, await import inside the function. The name as an item of a list of the file, by its index.
const KEMS = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'];

export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(KEMS[2]);
}
