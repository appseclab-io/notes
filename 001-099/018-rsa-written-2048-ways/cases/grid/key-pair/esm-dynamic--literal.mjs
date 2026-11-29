// Make an RSA key pair of 3,072 bits. ES module, await import inside the function. The control: written in the call.
export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
}
