// Make an SLH-DSA key pair. ES module, await import inside the function. The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-256f';

export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(SIGNATURE);
}
