const webCrypto = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global under another name. The name from an environment variable, with a default.
function run({ encryptionKey, secret }) {
  return webCrypto.subtle.encrypt({ name: process.env.SEAL_ALGORITHM || 'RSA-OAEP' }, encryptionKey, secret);
}

module.exports = { run };
