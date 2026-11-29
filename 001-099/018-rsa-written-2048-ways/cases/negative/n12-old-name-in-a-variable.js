const jwt = require('jsonwebtoken');

// What this service accepted before. Kept for a sentence in the answer.
const previous = 'RS256';

function run({ ecPublicKeyPem, ecToken }) {
  const payload = jwt.verify(ecToken, ecPublicKeyPem, { algorithms: ['ES256'] });
  return { payload, note: `tokens signed with ${previous} are refused` };
}

module.exports = { run };
