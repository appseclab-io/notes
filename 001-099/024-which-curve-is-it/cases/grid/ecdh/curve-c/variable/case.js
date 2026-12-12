const crypto = require('node:crypto');

function run() {
  let curve;
  curve = 'secp521r1';
  return crypto.createECDH(curve);
}

module.exports = { run };
