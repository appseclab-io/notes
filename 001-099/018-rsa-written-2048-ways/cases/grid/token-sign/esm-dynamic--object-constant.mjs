// Sign a token with RS256, through jsonwebtoken. ES module, await import inside the function. The object in a constant of the file.
const SIGN_OPTIONS = { algorithm: 'RS256' };

export async function run({ privateKeyPem }) {
  const { default: jwt } = await import('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, SIGN_OPTIONS);
}
