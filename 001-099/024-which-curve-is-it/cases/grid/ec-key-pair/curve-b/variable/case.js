const crypto = require('node:crypto');

function run() {
  let curve;
  curve = 'secp384r1';
  return crypto.generateKeyPairSync('ec', { namedCurve: curve });
}

module.exports = { run };
