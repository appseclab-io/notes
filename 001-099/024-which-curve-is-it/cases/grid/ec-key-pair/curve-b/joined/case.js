const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'secp' + '384r1' });
}

module.exports = { run };
