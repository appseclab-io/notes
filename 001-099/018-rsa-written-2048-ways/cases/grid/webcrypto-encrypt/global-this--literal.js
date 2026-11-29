// Encrypt with RSA through WebCrypto: RSA-OAEP. globalThis.crypto. The control: written in the call.
function run({ encryptionKey, secret }) {
  return globalThis.crypto.subtle.encrypt({ name: 'RSA-OAEP' }, encryptionKey, secret);
}

module.exports = { run };
