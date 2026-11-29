const crypto = require('node:crypto');

// 02. A signature in one call, with PSS padding. The name in the call is the digest's
function signRelease(privateKey, release) {
  return crypto.sign('sha256', release, {
    key: privateKey,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: 32,
  });
}

module.exports = { signRelease };
