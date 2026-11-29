// Encrypt with RSA through WebCrypto: RSA-OAEP. globalThis.crypto. The name from an environment variable, with a default.
function run({ encryptionKey, secret }) {
  return globalThis.crypto.subtle.encrypt({ name: process.env.SEAL_ALGORITHM || 'RSA-OAEP' }, encryptionKey, secret);
}

module.exports = { run };
