// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, await import inside the function. One of two names, both RSA.
export async function run({ publicKey, secret }, other) {
  const { CompactEncrypt } = await import('jose');
  return new CompactEncrypt(secret).setProtectedHeader({ alg: other ? 'RSA-OAEP' : 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
}
