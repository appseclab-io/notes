const crypto = require('node:crypto');

async function run() {
  return crypto.generateKeyPairSync('x25519');
}

module.exports = { run };
