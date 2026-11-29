// Sign with RSA through WebCrypto: RSA-PSS. globalThis.crypto. The name from an environment variable, with a default.
function run({ signingKey, data }) {
  return globalThis.crypto.subtle.sign({ name: process.env.SIGN_ALGORITHM || 'RSA-PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
