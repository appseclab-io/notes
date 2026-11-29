// Make an RSA key pair of 3,072 bits. ES module, await import inside the function. The name in a constant inside the function.
export async function run() {
  const crypto = await import('node:crypto');
  const type = 'rsa';
  return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
}
