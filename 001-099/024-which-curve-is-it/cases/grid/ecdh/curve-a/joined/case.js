const crypto = require('node:crypto');

function run() {
  return crypto.createECDH('prime' + '256v1');
}

module.exports = { run };
