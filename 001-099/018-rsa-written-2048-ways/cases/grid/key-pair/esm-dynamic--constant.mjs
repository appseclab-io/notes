// Make an RSA key pair of 3,072 bits. ES module, await import inside the function. The name in a constant of the file.
const KEY_TYPE = 'rsa';

export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(KEY_TYPE, { modulusLength: 3072 });
}
