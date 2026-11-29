const { subtle } = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken by name from the global. The name as two strings joined with +.
function run({ encryptionKey, secret }) {
  return subtle.encrypt({ name: 'RSA-' + 'OAEP' }, encryptionKey, secret);
}

module.exports = { run };
