const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'prime' + '256v1' });
}

module.exports = { run };
