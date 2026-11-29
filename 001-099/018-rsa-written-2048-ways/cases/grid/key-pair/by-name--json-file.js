const { generateKeyPairSync } = require('node:crypto');
const settings = require('./settings.json');

// Make an RSA key pair of 3,072 bits. The function taken by name from the module. The name from a JSON file of the project.
function run() {
  return generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };
