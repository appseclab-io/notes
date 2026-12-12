const crypto = require('node:crypto');

function run() {
  let curve;
  curve = 'secp256k1';
  return crypto.createECDH(curve);
}

module.exports = { run };
