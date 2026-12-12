const crypto = require('node:crypto');

function curveName() {
  return 'secp256k1';
}

function run() {
  return crypto.createECDH(curveName());
}

module.exports = { run };
