// Make an RSA key pair of 3,072 bits. ES module, await import inside the function. The name from an environment variable, with a default.
export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(process.env.KEY_TYPE || 'rsa', { modulusLength: 3072 });
}
