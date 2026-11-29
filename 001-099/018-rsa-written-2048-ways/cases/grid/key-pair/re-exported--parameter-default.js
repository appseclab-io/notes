const crypto = require('./lib/crypto.js');

// Make an RSA key pair of 3,072 bits. The module re-exported by a file of the project. The name in a parameter with a default value.
function run(_input, type = 'rsa') {
  return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };
