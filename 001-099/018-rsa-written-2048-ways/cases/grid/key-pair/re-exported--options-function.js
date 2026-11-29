const crypto = require('./lib/crypto.js');

// Make an RSA key pair of 3,072 bits. The module re-exported by a file of the project. The options returned by a function.
function keyOptions() {
  return { modulusLength: 3072 };
}

function run() {
  return crypto.generateKeyPairSync('rsa', keyOptions());
}

module.exports = { run };
