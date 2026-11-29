// Sign a token with RS256, through jsonwebtoken. ES module, await import inside the function. The object under a name, inside the function.
export async function run({ privateKeyPem }) {
  const { default: jwt } = await import('jsonwebtoken');
  const options = { algorithm: 'RS256' };
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, options);
}
