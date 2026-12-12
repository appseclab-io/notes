const crypto = require('node:crypto');
const settings = require('./settings.json');

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: settings.curve });
}

module.exports = { run };
