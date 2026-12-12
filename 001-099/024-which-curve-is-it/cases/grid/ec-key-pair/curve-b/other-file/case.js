const crypto = require('node:crypto');
const settings = require('./settings.js');

function run() {
  return crypto.generateKeyPairSync('ec', { namedCurve: settings.curve });
}

module.exports = { run };
