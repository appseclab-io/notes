// Sign a token with RS256, through jsonwebtoken. require inside the function. The name as the first item of a list.
const ALLOWED = ['RS256', 'PS256'];

function run({ privateKeyPem }) {
  const jwt = require('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: ALLOWED[0] });
}

module.exports = { run };
