const { privateKey: moduleKey } = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

async function sendAll(messages) {
  const key = moduleKey;
  for (const peer of messages) {
    await agree(key, peer);
  }
}

export async function main(messages) {
  await sendAll(messages);
}
