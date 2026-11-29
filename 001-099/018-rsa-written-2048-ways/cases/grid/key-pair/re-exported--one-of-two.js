const crypto = require('./lib/crypto.js');

// Make an RSA key pair of 3,072 bits. The module re-exported by a file of the project. One of two names, both RSA.
function run(_input, other) {
  return crypto.generateKeyPairSync(other ? 'rsa-pss' : 'rsa', { modulusLength: 3072 });
}

module.exports = { run };
