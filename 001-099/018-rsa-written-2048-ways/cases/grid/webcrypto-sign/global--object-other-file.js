const { RSA_PSS } = require('./settings.js');

// Sign with RSA through WebCrypto: RSA-PSS. The global crypto, with no import. The object from another file of the project.
function run({ signingKey, data }) {
  return crypto.subtle.sign(RSA_PSS, signingKey, data);
}

module.exports = { run };
