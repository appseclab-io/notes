const { subtle } = globalThis.crypto;

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken by name from the global. The name from an environment variable, with a default.
function run({ signingKey, data }) {
  return subtle.sign({ name: process.env.SIGN_ALGORITHM || 'RSA-PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
