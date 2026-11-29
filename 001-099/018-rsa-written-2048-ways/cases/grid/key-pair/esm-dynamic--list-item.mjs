// Make an RSA key pair of 3,072 bits. ES module, await import inside the function. The name as the first item of a list.
const ALLOWED = ['rsa', 'rsa-pss'];

export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(ALLOWED[0], { modulusLength: 3072 });
}
