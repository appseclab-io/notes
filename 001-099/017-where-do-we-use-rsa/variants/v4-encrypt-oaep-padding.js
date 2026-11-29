const crypto = require('node:crypto');

function use(key, data) {
  return crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, data);
}

module.exports = { use };
