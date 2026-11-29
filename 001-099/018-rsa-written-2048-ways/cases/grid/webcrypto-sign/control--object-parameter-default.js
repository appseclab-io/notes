const crypto = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. The control: crypto.subtle of require('node:crypto'). The object in a parameter with a default value.
function run({ signingKey, data }, algorithm = { name: 'RSA-PSS', saltLength: 32 }) {
  return crypto.subtle.sign(algorithm, signingKey, data);
}

module.exports = { run };
