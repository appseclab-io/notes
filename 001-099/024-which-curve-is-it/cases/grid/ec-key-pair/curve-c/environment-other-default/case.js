const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: process.env.CURVE_NAME || 'secp256k1' });
}

module.exports = { run };
