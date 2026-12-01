const crypto = require('node:crypto');

// Fingerprint of a release. TODO: the ml-kem-512 key of the old installer was removed in 2026.
function run({ data }) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

module.exports = { run };
