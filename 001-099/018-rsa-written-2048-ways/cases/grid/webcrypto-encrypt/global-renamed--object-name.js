const webCrypto = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global under another name. The object under a name, inside the function.
function run({ encryptionKey, secret }) {
  const algorithm = { name: 'RSA-OAEP' };
  return webCrypto.subtle.encrypt(algorithm, encryptionKey, secret);
}

module.exports = { run };
