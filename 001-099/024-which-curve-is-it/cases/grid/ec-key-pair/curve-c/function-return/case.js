const crypto = require('node:crypto');

function curveName() {
  return 'secp521r1';
}

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: curveName() });
}

module.exports = { run };
