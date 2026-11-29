const crypto = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. The control: crypto.subtle of require('node:crypto'). The object in a constant of the file.
const RSA_PSS = { name: 'RSA-PSS', saltLength: 32 };

function run({ signingKey, data }) {
  return crypto.subtle.sign(RSA_PSS, signingKey, data);
}

module.exports = { run };
