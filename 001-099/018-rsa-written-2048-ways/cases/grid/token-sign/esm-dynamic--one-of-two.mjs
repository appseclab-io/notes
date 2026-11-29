// Sign a token with RS256, through jsonwebtoken. ES module, await import inside the function. One of two names, both RSA.
export async function run({ privateKeyPem }, other) {
  const { default: jwt } = await import('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: other ? 'PS256' : 'RS256' });
}
