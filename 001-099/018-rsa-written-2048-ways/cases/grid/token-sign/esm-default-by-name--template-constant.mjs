import jwt from 'jsonwebtoken';

const { sign } = jwt;

// Sign a token with RS256, through jsonwebtoken. ES module, default import, then the function taken by name. The name in a template literal with a constant inside.
export function run({ privateKeyPem }) {
  const bits = 256;
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: `RS${bits}` });
}
