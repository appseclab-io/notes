const crypto = require('node:crypto');

function run() {
  let curve;
  curve = 'secp384r1';
  return crypto.createECDH(curve);
}

module.exports = { run };
