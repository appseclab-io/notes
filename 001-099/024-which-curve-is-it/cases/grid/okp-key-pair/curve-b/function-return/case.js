const crypto = require('node:crypto');

function curveName() {
  return 'x448';
}

function run() {
  return crypto.generateKeyPairSync(curveName());
}

module.exports = { run };
