// Make an ML-KEM key pair. ES module, await import inside the function. The control: the name written in the call.
export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync('ml-kem-1024');
}
