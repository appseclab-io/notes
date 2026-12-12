const crypto = require('node:crypto');

const CURVE = 'prime256v1';

function run() {
  return crypto.createECDH(CURVE);
}

module.exports = { run };
