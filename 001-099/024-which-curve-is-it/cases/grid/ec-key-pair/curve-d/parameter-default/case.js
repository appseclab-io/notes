const crypto = require('node:crypto');

function run(_input, curve = 'secp256k1') {
  return crypto.generateKeyPairSync('ec', { namedCurve: curve });
}

module.exports = { run };
