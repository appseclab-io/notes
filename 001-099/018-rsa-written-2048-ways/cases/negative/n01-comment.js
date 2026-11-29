const crypto = require('node:crypto');

// Fingerprint of a release. TODO: the old RSA-SHA256 signature of releases was removed in 2025.
function run({ data }) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

module.exports = { run };
