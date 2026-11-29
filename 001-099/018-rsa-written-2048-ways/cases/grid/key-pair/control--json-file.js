const crypto = require('node:crypto');
const settings = require('./settings.json');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The name from a JSON file of the project.
function run() {
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };
