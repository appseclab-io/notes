import settings from './settings.json' with { type: 'json' };

// Sign a token with RS256, through jsonwebtoken. ES module, await import inside the function. The name from a JSON file of the project.
export async function run({ privateKeyPem }) {
  const { default: jwt } = await import('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}
