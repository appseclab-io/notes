// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken inside the function. The object in a parameter with a default value.
function run({ encryptionKey, secret }, algorithm = { name: 'RSA-OAEP' }) {
  const { subtle } = crypto;
  return subtle.encrypt(algorithm, encryptionKey, secret);
}

module.exports = { run };
