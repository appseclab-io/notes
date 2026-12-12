const crypto = require('node:crypto');

const CURVE = 'x448';

function run() {
  return crypto.generateKeyPairSync(CURVE);
}

module.exports = { run };
