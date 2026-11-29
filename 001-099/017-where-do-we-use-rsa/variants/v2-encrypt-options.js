const crypto = require('node:crypto');

function use(key, data) {
  return crypto.publicEncrypt({ key }, data);
}

module.exports = { use };
