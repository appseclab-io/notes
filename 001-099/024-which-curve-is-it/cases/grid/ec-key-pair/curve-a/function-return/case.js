const crypto = require('node:crypto');

function curveName() {
  return 'prime256v1';
}

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: curveName() });
}

module.exports = { run };
