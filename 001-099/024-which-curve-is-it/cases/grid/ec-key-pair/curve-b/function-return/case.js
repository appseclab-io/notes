const crypto = require('node:crypto');

function curveName() {
  return 'secp384r1';
}

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: curveName() });
}

module.exports = { run };
