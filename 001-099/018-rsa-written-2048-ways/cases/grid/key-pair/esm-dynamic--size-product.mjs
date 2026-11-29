// Make an RSA key pair of 3,072 bits. ES module, await import inside the function. The size as a product.
export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3 * 1024 });
}
