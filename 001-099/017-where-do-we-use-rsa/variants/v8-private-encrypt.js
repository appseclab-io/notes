const crypto = require('node:crypto');

function use(key, data) {
  return crypto.privateEncrypt(key, data);
}

module.exports = { use };
