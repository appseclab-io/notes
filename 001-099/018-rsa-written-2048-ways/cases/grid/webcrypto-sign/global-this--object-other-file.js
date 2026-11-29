const { RSA_PSS } = require('./settings.js');

// Sign with RSA through WebCrypto: RSA-PSS. globalThis.crypto. The object from another file of the project.
function run({ signingKey, data }) {
  return globalThis.crypto.subtle.sign(RSA_PSS, signingKey, data);
}

module.exports = { run };
