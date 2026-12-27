// Make an SLH-DSA key pair. ES module, await import inside the function. The name as the standard writes it, turned to lower case in the call.
export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync('SLH-DSA-SHAKE-256f'.toLowerCase());
}
