// Sign a token with RS256, through jsonwebtoken. ES module, await import inside the function. The name in a parameter with a default value.
export async function run({ privateKeyPem }, algorithm = 'RS256') {
  const { default: jwt } = await import('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}
