const crypto = require('./lib/crypto.js');

// Make an RSA key pair of 3,072 bits. The module re-exported by a file of the project. The name as the first item of a list.
const ALLOWED = ['rsa', 'rsa-pss'];

function run() {
  return crypto.generateKeyPairSync(ALLOWED[0], { modulusLength: 3072 });
}

module.exports = { run };
