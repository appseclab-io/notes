const crypto = require('node:crypto');

function run() {
  let curve;
  curve = 'ed448';
  return crypto.generateKeyPairSync(curve);
}

module.exports = { run };
