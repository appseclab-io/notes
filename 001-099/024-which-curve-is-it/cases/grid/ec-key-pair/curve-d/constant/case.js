const crypto = require('node:crypto');

const CURVE = 'secp256k1';

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: CURVE });
}

module.exports = { run };
