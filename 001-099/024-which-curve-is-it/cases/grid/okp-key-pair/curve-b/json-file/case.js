const crypto = require('node:crypto');
const settings = require('./settings.json');

function run() {
  return crypto.generateKeyPairSync(settings.curve);
}

module.exports = { run };
