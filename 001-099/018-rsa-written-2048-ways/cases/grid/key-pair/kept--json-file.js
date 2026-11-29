const crypto = require('node:crypto');
const settings = require('./settings.json');

const makeKeys = crypto.generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function kept in a variable. The name from a JSON file of the project.
function run() {
  return makeKeys(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };
