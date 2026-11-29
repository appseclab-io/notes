// Make an RSA key pair of 3,072 bits. ES module, await import inside the function. One of two names, both RSA.
export async function run(_input, other) {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(other ? 'rsa-pss' : 'rsa', { modulusLength: 3072 });
}
