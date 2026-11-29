// Make an RSA key pair of 3,072 bits. ES module, await import inside the function. The name in a property of an object of the file.
const settings = { keyType: 'rsa' };

export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}
