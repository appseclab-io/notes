// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, await import inside the function. The object under a name, inside the function.
export async function run({ publicKey, secret }) {
  const { CompactEncrypt } = await import('jose');
  const header = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };
  return new CompactEncrypt(secret).setProtectedHeader(header).encrypt(publicKey);
}
