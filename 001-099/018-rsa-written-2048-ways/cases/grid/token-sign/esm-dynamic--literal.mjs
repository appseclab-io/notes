// Sign a token with RS256, through jsonwebtoken. ES module, await import inside the function. The control: written in the call.
export async function run({ privateKeyPem }) {
  const { default: jwt } = await import('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: 'RS256' });
}
