// Make an ML-KEM key pair. ES module, await import inside the function. The name returned by a function of the file.
function kemName() {
  return 'ml-kem-1024';
}

export async function run() {
  const crypto = await import('node:crypto');
  return crypto.generateKeyPairSync(kemName());
}
