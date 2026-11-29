import { sodium, b64, unb64 } from './crypto.js';

export const api = {
  async register(body) {
    const r = await fetch('/api/register', {
      method: 'POST', headers: {'content-type':'application/json'},
      body: JSON.stringify(body),
    });
    if (!r.ok) throw new Error('register failed');
    return r.json();
  },
  async login(username, passphrase) {
    const r = await fetch('/api/login', {
      method: 'POST', headers: {'content-type':'application/json'},
      body: JSON.stringify({ username, passphrase }),
    });
    if (!r.ok) throw new Error('bad creds');
    return r.json();
  },
  async challenge() {
    return (await fetch('/api/challenge')).json();
  },
  async history(channelId) {
    return (await fetch(`/api/channel/${channelId}/history`)).json();
  },
};

export function connectWs(userId, signSec, onMsg) {
  const ws = new WebSocket(`ws://${location.host}/ws`);
  ws.binaryType = 'arraybuffer';
  ws.onopen = async () => {
    const { challenge } = await api.challenge();
    const sig = sodium.crypto_sign_detached(unb64(challenge), signSec);
    ws.send(JSON.stringify({ op: 'auth', user_id: userId, challenge, sig: b64(sig) }));
  };
  ws.onmessage = (e) => onMsg(JSON.parse(e.data));
  return ws;
}
