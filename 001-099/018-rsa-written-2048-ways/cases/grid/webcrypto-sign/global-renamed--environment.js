const webCrypto = globalThis.crypto;

// Sign with RSA through WebCrypto: RSA-PSS. The global under another name. The name from an environment variable, with a default.
function run({ signingKey, data }) {
  return webCrypto.subtle.sign({ name: process.env.SIGN_ALGORITHM || 'RSA-PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
