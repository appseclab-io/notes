const crypto = require('node:crypto');

function run(_input, curve = 'x448') {
  return crypto.generateKeyPairSync(curve);
}

module.exports = { run };
