// Sign a token with RS256, through jsonwebtoken. ES module, await import inside the function. The name in a property of a frozen object.
const settings = Object.freeze({ tokenAlgorithm: 'RS256' });

export async function run({ privateKeyPem }) {
  const { default: jwt } = await import('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}
