// Make an ML-KEM key pair. ES module, await import inside the function. One of two names, by a flag the run leaves unset.
export async function run(_input, fallback) {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(fallback ? 'ml-kem-768' : 'ml-kem-1024');
}
