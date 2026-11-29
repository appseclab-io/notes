// Encrypt with RSA through WebCrypto: RSA-OAEP. globalThis.crypto. The name as two strings joined with +.
function run({ encryptionKey, secret }) {
  return globalThis.crypto.subtle.encrypt({ name: 'RSA-' + 'OAEP' }, encryptionKey, secret);
}

module.exports = { run };
