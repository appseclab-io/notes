const crypto = require('node:crypto');

function run(_input, curve = 'secp384r1') {
  return crypto.generateKeyPairSync('ec', { namedCurve: curve });
}

module.exports = { run };
