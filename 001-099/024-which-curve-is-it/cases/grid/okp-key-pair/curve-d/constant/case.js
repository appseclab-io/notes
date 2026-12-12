const crypto = require('node:crypto');

const CURVE = 'ed448';

function run() {
  return crypto.generateKeyPairSync(CURVE);
}

module.exports = { run };
