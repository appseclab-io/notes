const crypto = require('./lib/crypto.js');

// Make an RSA key pair of 3,072 bits. The module re-exported by a file of the project. The name from an environment variable, with a default.
function run() {
  return crypto.generateKeyPairSync(process.env.KEY_TYPE || 'rsa', { modulusLength: 3072 });
}

module.exports = { run };
