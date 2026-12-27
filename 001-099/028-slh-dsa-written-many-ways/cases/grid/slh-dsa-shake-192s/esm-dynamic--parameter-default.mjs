// Make an SLH-DSA key pair. ES module, await import inside the function. The name in a parameter with a default value.
export async function run(_input, type = 'slh-dsa-shake-192s') {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(type);
}
