const crypto = require('node:crypto');

const CURVE = 'x25519';

function run() {
  return crypto.generateKeyPairSync(CURVE);
}

module.exports = { run };
