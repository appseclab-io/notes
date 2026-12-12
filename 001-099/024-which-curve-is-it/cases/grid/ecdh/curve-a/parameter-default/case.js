const crypto = require('node:crypto');

function run(_input, curve = 'prime256v1') {
  return crypto.createECDH(curve);
}

module.exports = { run };
