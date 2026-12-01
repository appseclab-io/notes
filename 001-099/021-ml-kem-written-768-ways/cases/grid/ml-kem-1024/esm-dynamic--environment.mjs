// Make an ML-KEM key pair. ES module, await import inside the function. The name from an environment variable the run does not set, with the same name as the default.
export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-kem-1024');
}
