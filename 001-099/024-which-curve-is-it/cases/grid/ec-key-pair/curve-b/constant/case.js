const crypto = require('node:crypto');

const CURVE = 'secp384r1';

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: CURVE });
}

module.exports = { run };
