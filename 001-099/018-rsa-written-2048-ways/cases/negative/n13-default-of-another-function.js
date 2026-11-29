const jwt = require('jsonwebtoken');

// Writes a sentence for the audit page. It signs nothing.
function describe(algorithm = 'RS256') {
  return `until 2025 the tokens were ${algorithm}`;
}

function run({ sharedSecret }) {
  return { note: describe(), token: jwt.sign({ sub: 'user-1' }, sharedSecret, { algorithm: 'HS256' }) };
}

module.exports = { run };
