const settings = require('./settings.json');

// Sign a token with RS256, through jsonwebtoken. require inside the function. The name from a JSON file of the project.
function run({ privateKeyPem }) {
  const jwt = require('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}

module.exports = { run };
