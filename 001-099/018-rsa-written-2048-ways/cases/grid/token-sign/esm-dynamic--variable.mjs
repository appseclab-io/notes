// Sign a token with RS256, through jsonwebtoken. ES module, await import inside the function. The name in a variable set on another line.
export async function run({ privateKeyPem }) {
  const { default: jwt } = await import('jsonwebtoken');
  let algorithm;
  algorithm = 'RS256';
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}
