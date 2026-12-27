// Make an SLH-DSA key pair. ES module, await import inside the function. The name in a variable set on another line.
export async function run() {
  const crypto = await import('node:crypto');
  let type;
  type = 'slh-dsa-shake-256f';
  return crypto.generateKeyPairSync(type);
}
