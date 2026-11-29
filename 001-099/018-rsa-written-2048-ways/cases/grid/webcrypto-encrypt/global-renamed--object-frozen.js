const webCrypto = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global under another name. The object frozen, in a constant of the file.
const RSA_OAEP = Object.freeze({ name: 'RSA-OAEP' });

function run({ encryptionKey, secret }) {
  return webCrypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}

module.exports = { run };
