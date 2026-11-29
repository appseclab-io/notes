const crypto = require('./lib/crypto.js');

// Make an RSA key pair of 3,072 bits. The module re-exported by a file of the project. The options under a name.
function run() {
  const options = { modulusLength: 3072 };
  return crypto.generateKeyPairSync('rsa', options);
}

module.exports = { run };
