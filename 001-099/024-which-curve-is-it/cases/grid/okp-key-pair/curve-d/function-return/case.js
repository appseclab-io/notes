const crypto = require('node:crypto');

function curveName() {
  return 'ed448';
}

function run() {
  return crypto.generateKeyPairSync(curveName());
}

module.exports = { run };
