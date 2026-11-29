const crypto = require('crypto');
const settings = require('./settings.json');

// Make an RSA key pair of 3,072 bits. require('crypto'), without the node: prefix. The name from a JSON file of the project.
function run() {
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };
