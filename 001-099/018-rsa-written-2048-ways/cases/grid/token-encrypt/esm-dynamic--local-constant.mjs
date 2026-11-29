// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, await import inside the function. The name in a constant inside the function.
export async function run({ publicKey, secret }) {
  const { CompactEncrypt } = await import('jose');
  const algorithm = 'RSA-OAEP-256';
  return new CompactEncrypt(secret).setProtectedHeader({ alg: algorithm, enc: 'A256GCM' }).encrypt(publicKey);
}
