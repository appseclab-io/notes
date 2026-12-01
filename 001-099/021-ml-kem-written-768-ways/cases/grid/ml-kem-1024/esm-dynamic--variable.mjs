// Make an ML-KEM key pair. ES module, await import inside the function. The name in a variable set on another line.
export async function run() {
  const crypto = await import('node:crypto');
  let type;
  type = 'ml-kem-1024';
  return crypto.generateKeyPairSync(type);
}
