const crypto = require('node:crypto');

function run() {
  let curve;
  curve = 'x25519';
  return crypto.generateKeyPairSync(curve);
}

module.exports = { run };
