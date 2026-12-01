// Make an ML-KEM key pair. ES module, await import inside the function. The name as two strings joined with +.
export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync('ml-kem-' + '1024');
}
