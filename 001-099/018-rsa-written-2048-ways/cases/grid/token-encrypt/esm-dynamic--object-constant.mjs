// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, await import inside the function. The object in a constant of the file.
const HEADER = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };

export async function run({ publicKey, secret }) {
  const { CompactEncrypt } = await import('jose');
  return new CompactEncrypt(secret).setProtectedHeader(HEADER).encrypt(publicKey);
}
