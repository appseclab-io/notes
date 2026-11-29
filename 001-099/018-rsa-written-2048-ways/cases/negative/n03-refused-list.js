const jwt = require('jsonwebtoken');

// The RSA names are the ones this service stopped accepting.
const REFUSED = ['RS256', 'RS384', 'RS512', 'PS256'];

function run({ ecPublicKeyPem, ecToken }) {
  const { alg } = jwt.decode(ecToken, { complete: true }).header;
  if (REFUSED.includes(alg)) throw new Error('refused');
  return jwt.verify(ecToken, ecPublicKeyPem, { algorithms: ['ES256'] });
}

module.exports = { run };
