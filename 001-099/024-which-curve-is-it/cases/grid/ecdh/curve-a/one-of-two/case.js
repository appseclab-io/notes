const crypto = require('node:crypto');

function run(_input, fallback) {
  return crypto.createECDH(fallback ? 'secp384r1' : 'prime256v1');
}

module.exports = { run };
