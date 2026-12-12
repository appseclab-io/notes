const crypto = require('node:crypto');

const CURVE = 'secp521r1';

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: CURVE });
}

module.exports = { run };
