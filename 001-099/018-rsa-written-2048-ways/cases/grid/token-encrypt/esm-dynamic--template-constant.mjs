// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, await import inside the function. The name in a template literal with a constant inside.
export async function run({ publicKey, secret }) {
  const { CompactEncrypt } = await import('jose');
  const bits = 256;
  return new CompactEncrypt(secret).setProtectedHeader({ alg: `RSA-OAEP-${bits}`, enc: 'A256GCM' }).encrypt(publicKey);
}
