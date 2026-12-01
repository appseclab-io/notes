import { keep, sealWithKept } from '../../lib/vault-aes.mjs';

async function store() {
  keep(await crypto.subtle.importKey('raw', Buffer.from(process.env.DATA_KEY, 'base64'), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']));
}

export async function main(messages) {
  await store();
  for (const message of messages) {
    await sealWithKept(message);
  }
}
