// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken inside the function. The name from an environment variable, with a default.
function run({ encryptionKey, secret }) {
  const { subtle } = crypto;
  return subtle.encrypt({ name: process.env.SEAL_ALGORITHM || 'RSA-OAEP' }, encryptionKey, secret);
}

module.exports = { run };
