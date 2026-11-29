// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, await import inside the function. The name from an environment variable, with a default.
export async function run({ publicKey, secret }) {
  const { CompactEncrypt } = await import('jose');
  return new CompactEncrypt(secret).setProtectedHeader({ alg: process.env.KEY_ALGORITHM || 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
}
