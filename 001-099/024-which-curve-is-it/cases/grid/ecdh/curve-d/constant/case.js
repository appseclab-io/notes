const crypto = require('node:crypto');

const CURVE = 'secp256k1';

function run() {
  return crypto.createECDH(CURVE);
}

module.exports = { run };
