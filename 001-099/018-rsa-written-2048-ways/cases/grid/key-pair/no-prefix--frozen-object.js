const crypto = require('crypto');

// Make an RSA key pair of 3,072 bits. require('crypto'), without the node: prefix. The name in a property of a frozen object.
const settings = Object.freeze({ keyType: 'rsa' });

function run() {
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };
