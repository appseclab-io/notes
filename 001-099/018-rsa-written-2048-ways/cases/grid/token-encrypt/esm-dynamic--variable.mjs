// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, await import inside the function. The name in a variable set on another line.
export async function run({ publicKey, secret }) {
  const { CompactEncrypt } = await import('jose');
  let algorithm;
  algorithm = 'RSA-OAEP-256';
  return new CompactEncrypt(secret).setProtectedHeader({ alg: algorithm, enc: 'A256GCM' }).encrypt(publicKey);
}
