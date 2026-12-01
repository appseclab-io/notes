// Make an ML-KEM key pair. ES module, await import inside the function. The name in a constant of the file.
const KEM = 'ml-kem-1024';

export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(KEM);
}
