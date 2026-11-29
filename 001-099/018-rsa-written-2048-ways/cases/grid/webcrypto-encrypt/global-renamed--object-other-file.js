const webCrypto = globalThis.crypto;
const { RSA_OAEP } = require('./settings.js');

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global under another name. The object from another file of the project.
function run({ encryptionKey, secret }) {
  return webCrypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}

module.exports = { run };
