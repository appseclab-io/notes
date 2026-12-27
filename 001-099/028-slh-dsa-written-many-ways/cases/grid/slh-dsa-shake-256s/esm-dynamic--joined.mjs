// Make an SLH-DSA key pair. ES module, await import inside the function. The name as two strings joined with +.
export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync('slh-dsa-shake-' + '256s');
}
