// Make an RSA key pair of 3,072 bits. ES module, await import inside the function. The options under a name.
export async function run() {
  const crypto = await import('node:crypto');
  const options = { modulusLength: 3072 };
  return crypto.generateKeyPairSync('rsa', options);
}
