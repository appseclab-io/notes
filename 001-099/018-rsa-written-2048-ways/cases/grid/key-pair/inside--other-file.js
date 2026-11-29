const settings = require('./settings.js');

// Make an RSA key pair of 3,072 bits. require inside the function. The name from another file of the project.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };
