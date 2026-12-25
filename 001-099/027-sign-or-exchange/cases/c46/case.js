const crypto = require('node:crypto');

async function run() {
  return crypto.generateKeyPairSync('ed25519');
}

module.exports = { run };
