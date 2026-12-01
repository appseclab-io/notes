let cached;

async function lazyKey() {
  if (!cached) {
    cached = (await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])).privateKey;
  }
  return cached;
}

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

export async function main(messages) {
  for (const peer of messages) {
    await agree(await lazyKey(), peer);
  }
}
