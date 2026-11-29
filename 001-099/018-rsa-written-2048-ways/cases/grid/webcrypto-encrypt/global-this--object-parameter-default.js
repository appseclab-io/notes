// Encrypt with RSA through WebCrypto: RSA-OAEP. globalThis.crypto. The object in a parameter with a default value.
function run({ encryptionKey, secret }, algorithm = { name: 'RSA-OAEP' }) {
  return globalThis.crypto.subtle.encrypt(algorithm, encryptionKey, secret);
}

module.exports = { run };
