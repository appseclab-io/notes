// Make an RSA key pair of 3,072 bits. ES module, await import inside the function. The name in a parameter with a default value.
export async function run(_input, type = 'rsa') {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
}
