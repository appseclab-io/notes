const crypto = require('node:crypto');

// 04. Checking a signature in one call. Nothing in this file says RSA: the key decides
function releaseIsSigned(publicKey, release, signature) {
  return crypto.verify('sha256', release, publicKey, signature);
}

module.exports = { releaseIsSigned };
