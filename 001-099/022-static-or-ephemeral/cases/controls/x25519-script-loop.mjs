import { peers } from '../lib/inputs.mjs';

for (const peer of peers) {
  const { privateKey } = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  await crypto.subtle.deriveBits({ name: 'X25519', public: peer }, privateKey, 256);
}
