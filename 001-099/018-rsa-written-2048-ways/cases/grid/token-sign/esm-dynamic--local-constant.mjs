// Sign a token with RS256, through jsonwebtoken. ES module, await import inside the function. The name in a constant inside the function.
export async function run({ privateKeyPem }) {
  const { default: jwt } = await import('jsonwebtoken');
  const algorithm = 'RS256';
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}
