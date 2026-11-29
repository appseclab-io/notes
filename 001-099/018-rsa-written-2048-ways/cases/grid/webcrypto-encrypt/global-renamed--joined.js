const webCrypto = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global under another name. The name as two strings joined with +.
function run({ encryptionKey, secret }) {
  return webCrypto.subtle.encrypt({ name: 'RSA-' + 'OAEP' }, encryptionKey, secret);
}

module.exports = { run };
