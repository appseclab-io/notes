async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

async function makeUser() {
  const key = await crypto.subtle.importKey('pkcs8', Buffer.from(process.env.AGREEMENT_KEY, 'base64'), { name: 'X25519' }, true, ['deriveBits']);
  return (peer) => agree(key, peer);
}

export async function main(messages) {
  for (const peer of messages) {
    const useKey = await makeUser();
    await useKey(peer);
  }
}
