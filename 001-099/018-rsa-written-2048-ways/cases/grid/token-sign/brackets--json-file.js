const jwt = require('jsonwebtoken');
const settings = require('./settings.json');

// Sign a token with RS256, through jsonwebtoken. The function reached with brackets. The name from a JSON file of the project.
function run({ privateKeyPem }) {
  return jwt['sign']({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}

module.exports = { run };
