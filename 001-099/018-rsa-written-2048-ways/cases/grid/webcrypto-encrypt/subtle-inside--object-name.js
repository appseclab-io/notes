// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken inside the function. The object under a name, inside the function.
function run({ encryptionKey, secret }) {
  const { subtle } = crypto;
  const algorithm = { name: 'RSA-OAEP' };
  return subtle.encrypt(algorithm, encryptionKey, secret);
}

module.exports = { run };
