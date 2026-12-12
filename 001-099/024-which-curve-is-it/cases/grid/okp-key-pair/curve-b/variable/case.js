const crypto = require('node:crypto');

function run() {
  let curve;
  curve = 'x448';
  return crypto.generateKeyPairSync(curve);
}

module.exports = { run };
