const webCrypto = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global under another name. The name in lower case.
function run({ encryptionKey, secret }) {
  return webCrypto.subtle.encrypt({ name: 'rsa-oaep' }, encryptionKey, secret);
}

module.exports = { run };
