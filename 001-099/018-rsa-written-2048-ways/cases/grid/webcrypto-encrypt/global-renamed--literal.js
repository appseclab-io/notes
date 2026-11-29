const webCrypto = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global under another name. The control: written in the call.
function run({ encryptionKey, secret }) {
  return webCrypto.subtle.encrypt({ name: 'RSA-OAEP' }, encryptionKey, secret);
}

module.exports = { run };
