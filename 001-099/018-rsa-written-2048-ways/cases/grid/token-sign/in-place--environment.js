// Sign a token with RS256, through jsonwebtoken. No name for the module: the require call used in place. The name from an environment variable, with a default.
function run({ privateKeyPem }) {
  return require('jsonwebtoken').sign({ sub: 'user-1' }, privateKeyPem, { algorithm: process.env.TOKEN_ALGORITHM || 'RS256' });
}

module.exports = { run };
