import { peers } from '../lib/inputs.mjs';

const { privateKey } = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
for (const peer of peers) {
  await crypto.subtle.deriveBits({ name: 'X25519', public: peer }, privateKey, 256);
}
