// Sign a token with RS256, through jsonwebtoken. ES module, await import inside the function. The name from an environment variable, with a default.
export async function run({ privateKeyPem }) {
  const { default: jwt } = await import('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: process.env.TOKEN_ALGORITHM || 'RS256' });
}
