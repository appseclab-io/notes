const jwt = require('jsonwebtoken');

// RS256 is refused before the token is checked. The only algorithm accepted is ES256.
function run({ ecPublicKeyPem, ecToken }) {
  const { alg } = jwt.decode(ecToken, { complete: true }).header;
  if (alg === 'RS256') throw new Error('refused');
  return jwt.verify(ecToken, ecPublicKeyPem, { algorithms: ['ES256'] });
}

module.exports = { run };
