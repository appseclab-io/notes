const crypto = require('node:crypto');

function run() {
  return crypto.createECDH(' prime256v1 '.trim());
}

module.exports = { run };
