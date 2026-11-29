// Make an RSA key pair of 3,072 bits. ES module, await import inside the function. The options returned by a function.
function keyOptions() {
  return { modulusLength: 3072 };
}

export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync('rsa', keyOptions());
}
