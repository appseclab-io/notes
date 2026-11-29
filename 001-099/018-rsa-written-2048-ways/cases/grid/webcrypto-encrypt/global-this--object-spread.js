// Encrypt with RSA through WebCrypto: RSA-OAEP. globalThis.crypto. The object spread from a base.
const BASE = { name: 'RSA-OAEP' };

function run({ encryptionKey, secret }) {
  return globalThis.crypto.subtle.encrypt({ ...BASE }, encryptionKey, secret);
}

module.exports = { run };
