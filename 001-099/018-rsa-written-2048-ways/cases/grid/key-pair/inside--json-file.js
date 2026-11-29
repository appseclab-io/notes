const settings = require('./settings.json');

// Make an RSA key pair of 3,072 bits. require inside the function. The name from a JSON file of the project.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };
