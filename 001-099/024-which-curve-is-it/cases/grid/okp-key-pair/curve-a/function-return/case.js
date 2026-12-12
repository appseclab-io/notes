const crypto = require('node:crypto');

function curveName() {
  return 'x25519';
}

function run() {
  return crypto.generateKeyPairSync(curveName());
}

module.exports = { run };
