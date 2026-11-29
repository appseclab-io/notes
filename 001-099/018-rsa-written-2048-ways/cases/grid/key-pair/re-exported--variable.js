const crypto = require('./lib/crypto.js');

// Make an RSA key pair of 3,072 bits. The module re-exported by a file of the project. The name in a variable set on another line.
function run() {
  let type;
  type = 'rsa';
  return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };
