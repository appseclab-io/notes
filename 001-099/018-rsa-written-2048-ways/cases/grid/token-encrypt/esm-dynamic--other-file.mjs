import settings from './settings.mjs';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, await import inside the function. The name from another file of the project.
export async function run({ publicKey, secret }) {
  const { CompactEncrypt } = await import('jose');
  return new CompactEncrypt(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
}
