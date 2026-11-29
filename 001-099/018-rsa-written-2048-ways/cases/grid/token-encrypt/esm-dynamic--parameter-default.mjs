// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, await import inside the function. The name in a parameter with a default value.
export async function run({ publicKey, secret }, algorithm = 'RSA-OAEP-256') {
  const { CompactEncrypt } = await import('jose');
  return new CompactEncrypt(secret).setProtectedHeader({ alg: algorithm, enc: 'A256GCM' }).encrypt(publicKey);
}
