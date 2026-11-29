const { webcrypto } = require('crypto');
const { RSA_PSS } = require('./settings.js');

// Sign with RSA through WebCrypto: RSA-PSS. webcrypto taken by name from require('crypto'). The object from another file of the project.
function run({ signingKey, data }) {
  return webcrypto.subtle.sign(RSA_PSS, signingKey, data);
}

module.exports = { run };
