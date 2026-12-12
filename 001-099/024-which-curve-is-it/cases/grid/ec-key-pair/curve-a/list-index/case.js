const crypto = require('node:crypto');

const CURVES = ['prime256v1', 'secp384r1', 'secp521r1', 'secp256k1'];

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: CURVES[0] });
}

module.exports = { run };
