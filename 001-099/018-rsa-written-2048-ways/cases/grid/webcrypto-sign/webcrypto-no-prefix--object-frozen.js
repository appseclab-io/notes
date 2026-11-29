const { webcrypto } = require('crypto');

// Sign with RSA through WebCrypto: RSA-PSS. webcrypto taken by name from require('crypto'). The object frozen, in a constant of the file.
const RSA_PSS = Object.freeze({ name: 'RSA-PSS', saltLength: 32 });

function run({ signingKey, data }) {
  return webcrypto.subtle.sign(RSA_PSS, signingKey, data);
}

module.exports = { run };
