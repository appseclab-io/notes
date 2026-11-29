import jwt from 'jsonwebtoken';

const { sign } = jwt;

// Sign a token with RS256, through jsonwebtoken. ES module, default import, then the function taken by name. The object under a name, inside the function.
export function run({ privateKeyPem }) {
  const options = { algorithm: 'RS256' };
  return sign({ sub: 'user-1' }, privateKeyPem, options);
}
