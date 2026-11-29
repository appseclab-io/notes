const { sign } = require('jsonwebtoken');
const settings = require('./settings.json');

// Sign a token with RS256, through jsonwebtoken. The function taken by name from the module. The name from a JSON file of the project.
function run({ privateKeyPem }) {
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}

module.exports = { run };
