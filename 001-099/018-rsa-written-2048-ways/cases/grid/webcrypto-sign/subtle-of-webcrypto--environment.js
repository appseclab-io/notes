const { subtle } = require('node:crypto').webcrypto;

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken from webcrypto of the module. The name from an environment variable, with a default.
function run({ signingKey, data }) {
  return subtle.sign({ name: process.env.SIGN_ALGORITHM || 'RSA-PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
