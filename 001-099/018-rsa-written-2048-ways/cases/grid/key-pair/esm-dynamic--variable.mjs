// Make an RSA key pair of 3,072 bits. ES module, await import inside the function. The name in a variable set on another line.
export async function run() {
  const crypto = await import('node:crypto');
  let type;
  type = 'rsa';
  return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
}
