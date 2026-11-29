// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken inside the function. The name in lower case.
function run({ encryptionKey, secret }) {
  const { subtle } = crypto;
  return subtle.encrypt({ name: 'rsa-oaep' }, encryptionKey, secret);
}

module.exports = { run };
