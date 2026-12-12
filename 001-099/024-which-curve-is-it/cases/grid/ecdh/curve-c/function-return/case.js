const crypto = require('node:crypto');

function curveName() {
  return 'secp521r1';
}

function run() {
  return crypto.createECDH(curveName());
}

module.exports = { run };
