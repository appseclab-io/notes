const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The options joined with Object.assign.
const BASE = { modulusLength: 3072 };

function run() {
  return crypto.generateKeyPairSync('rsa', Object.assign({}, BASE));
}

module.exports = { run };
