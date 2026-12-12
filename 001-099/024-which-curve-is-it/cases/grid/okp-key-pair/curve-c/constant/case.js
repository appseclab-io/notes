const crypto = require('node:crypto');

const CURVE = 'ed25519';

function run() {
  return crypto.generateKeyPairSync(CURVE);
}

module.exports = { run };
