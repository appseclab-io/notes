const crypto = require('node:crypto');

const CURVE = 'secp384r1';

function run() {
  return crypto.createECDH(CURVE);
}

module.exports = { run };
