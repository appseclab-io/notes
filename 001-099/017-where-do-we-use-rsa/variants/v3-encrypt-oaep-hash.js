const crypto = require('node:crypto');

function use(key, data) {
  return crypto.publicEncrypt({ key, oaepHash: 'sha256' }, data);
}

module.exports = { use };
