// Sign a token with RS256, through jsonwebtoken. ES module, await import inside the function. The name as the first item of a list.
const ALLOWED = ['RS256', 'PS256'];

export async function run({ privateKeyPem }) {
  const { default: jwt } = await import('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: ALLOWED[0] });
}
