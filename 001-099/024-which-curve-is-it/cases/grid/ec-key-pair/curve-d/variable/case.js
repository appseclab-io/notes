const crypto = require('node:crypto');

function run() {
  let curve;
  curve = 'secp256k1';
  return crypto.generateKeyPairSync('ec', { namedCurve: curve });
}

module.exports = { run };
