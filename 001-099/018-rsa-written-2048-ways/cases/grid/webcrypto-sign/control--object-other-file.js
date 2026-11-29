const crypto = require('node:crypto');
const { RSA_PSS } = require('./settings.js');

// Sign with RSA through WebCrypto: RSA-PSS. The control: crypto.subtle of require('node:crypto'). The object from another file of the project.
function run({ signingKey, data }) {
  return crypto.subtle.sign(RSA_PSS, signingKey, data);
}

module.exports = { run };
