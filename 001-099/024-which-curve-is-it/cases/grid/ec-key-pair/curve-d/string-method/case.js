const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: ' secp256k1 '.trim() });
}

module.exports = { run };
