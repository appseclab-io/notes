// Sign a token with RS256, through jsonwebtoken. ES module, await import inside the function. The name in a template literal with a constant inside.
export async function run({ privateKeyPem }) {
  const { default: jwt } = await import('jsonwebtoken');
  const bits = 256;
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: `RS${bits}` });
}
