const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'secp521r1' });
}

module.exports = { run };
