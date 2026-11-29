const crypto = require('crypto');
const settings = require('./settings.js');

// Make an RSA key pair of 3,072 bits. require('crypto'), without the node: prefix. The name from another file of the project.
function run() {
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };
