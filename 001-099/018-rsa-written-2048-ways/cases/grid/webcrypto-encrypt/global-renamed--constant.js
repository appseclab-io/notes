const webCrypto = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global under another name. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-OAEP';

function run({ encryptionKey, secret }) {
  return webCrypto.subtle.encrypt({ name: ALGORITHM_NAME }, encryptionKey, secret);
}

module.exports = { run };
