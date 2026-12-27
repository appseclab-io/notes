// Make an SLH-DSA key pair. ES module, await import inside the function. The name returned by a function of the file.
function signatureName() {
  return 'slh-dsa-shake-192f';
}

export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(signatureName());
}
