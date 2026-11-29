const webCrypto = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global under another name. The object in a parameter with a default value.
function run({ encryptionKey, secret }, algorithm = { name: 'RSA-OAEP' }) {
  return webCrypto.subtle.encrypt(algorithm, encryptionKey, secret);
}

module.exports = { run };
