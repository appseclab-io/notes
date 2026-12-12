const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: ' secp384r1 '.trim() });
}

module.exports = { run };
