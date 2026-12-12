const crypto = require('node:crypto');

function curveName() {
  return 'secp384r1';
}

function run() {
  return crypto.createECDH(curveName());
}

module.exports = { run };
