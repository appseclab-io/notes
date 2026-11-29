const crypto = require('./lib/crypto.js');
const settings = require('./settings.json');

// Make an RSA key pair of 3,072 bits. The module re-exported by a file of the project. The name from a JSON file of the project.
function run() {
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };
