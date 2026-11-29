const webCrypto = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global under another name. The object spread from a base.
const BASE = { name: 'RSA-OAEP' };

function run({ encryptionKey, secret }) {
  return webCrypto.subtle.encrypt({ ...BASE }, encryptionKey, secret);
}

module.exports = { run };
