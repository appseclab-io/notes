// Make an SLH-DSA key pair. ES module, await import inside the function. The control: the name written in the call.
export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync('slh-dsa-shake-256f');
}
