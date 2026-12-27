// Make an SLH-DSA key pair. ES module, await import inside the function. The name in a template literal, with the level as a number.
export async function run() {
  const crypto = await import('node:crypto');
  const level = 128;
  return crypto.generateKeyPairSync(`slh-dsa-shake-${level}s`);
}
