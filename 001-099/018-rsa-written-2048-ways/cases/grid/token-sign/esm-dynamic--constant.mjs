// Sign a token with RS256, through jsonwebtoken. ES module, await import inside the function. The name in a constant of the file.
const ALGORITHM = 'RS256';

export async function run({ privateKeyPem }) {
  const { default: jwt } = await import('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: ALGORITHM });
}
