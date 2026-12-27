const crypto = require('node:crypto');

// Fingerprint of a release. The slh-dsa-sha2-128s signing key of the old installer was retired in 2026.
function run({ data }) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

module.exports = { run };
