// Make an SLH-DSA key pair. ES module, await import inside the function. The name from an environment variable the run does not set, with the same name as the default.
export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-256f');
}
