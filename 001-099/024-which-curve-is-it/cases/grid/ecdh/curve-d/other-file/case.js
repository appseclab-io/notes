const crypto = require('node:crypto');
const settings = require('./settings.js');

function run() {
  return crypto.createECDH(settings.curve);
}

module.exports = { run };
