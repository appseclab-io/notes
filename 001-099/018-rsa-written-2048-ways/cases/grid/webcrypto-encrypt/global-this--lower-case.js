// Encrypt with RSA through WebCrypto: RSA-OAEP. globalThis.crypto. The name in lower case.
function run({ encryptionKey, secret }) {
  return globalThis.crypto.subtle.encrypt({ name: 'rsa-oaep' }, encryptionKey, secret);
}

module.exports = { run };
