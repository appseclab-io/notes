const crypto = require('node:crypto');

function curveName() {
  return 'secp256k1';
}

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: curveName() });
}

module.exports = { run };
