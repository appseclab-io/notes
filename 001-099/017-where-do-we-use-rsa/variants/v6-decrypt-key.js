const crypto = require('node:crypto');

function use(key, data) {
  return crypto.privateDecrypt(key, data);
}

module.exports = { use };
