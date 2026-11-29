const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The name in a property of a frozen object.
const settings = Object.freeze({ keyType: 'rsa' });

function run() {
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };
