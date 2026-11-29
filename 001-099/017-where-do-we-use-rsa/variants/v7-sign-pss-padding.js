const crypto = require('node:crypto');

function use(key, data) {
  return crypto.sign('sha256', data, { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING });
}

module.exports = { use };
