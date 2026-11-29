// Sign a token with RS256, through jsonwebtoken. No name for the module: the require call used in place. The object spread from a base.
const BASE = { algorithm: 'RS256' };

function run({ privateKeyPem }) {
  return require('jsonwebtoken').sign({ sub: 'user-1' }, privateKeyPem, { ...BASE });
}

module.exports = { run };
