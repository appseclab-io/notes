const crypto = require('node:crypto');

const CURVES = ['x25519', 'x448', 'ed25519', 'ed448'];

function run() {
  return crypto.generateKeyPairSync(CURVES[3]);
}

module.exports = { run };
