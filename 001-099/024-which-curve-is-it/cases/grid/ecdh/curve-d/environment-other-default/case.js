const crypto = require('node:crypto');

function run() {
  return crypto.createECDH(process.env.CURVE_NAME || 'prime256v1');
}

module.exports = { run };
