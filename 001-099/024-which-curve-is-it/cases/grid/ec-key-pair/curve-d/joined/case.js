const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'secp' + '256k1' });
}

module.exports = { run };
