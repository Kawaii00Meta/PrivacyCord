import { db } from './db.mjs';
import { sodium, verify, randId } from './crypto.mjs';

const rooms = new Map(); // channel_id -> Set<ws>

export function attachWs(app) {
  app.get('/ws', { websocket: true }, (conn, req) => {
    const ws = conn.socket;
    let user = null;

    ws.on('message', (raw) => {
      let m; try { m = JSON.parse(raw.toString()); } catch { return; }

      if (m.op === 'auth') {
        const row = db.prepare('SELECT id, sign_pub FROM users WHERE id=?').get(m.user_id);
        if (!row) return ws.close();
        const challenge = Buffer.from(m.challenge, 'base64');
        const sig = Buffer.from(m.sig, 'base64');
        if (!verify(row.sign_pub, sig, challenge)) return ws.close();
        user = row.id;
        ws.send(JSON.stringify({ op: 'auth_ok' }));
      }
      else if (m.op === 'join' && user) {
        const member = db.prepare(
          'SELECT 1 FROM channel_members WHERE channel_id=? AND user_id=?'
        ).get(m.channel_id, user);
        if (!member) return;
        if (!rooms.has(m.channel_id)) rooms.set(m.channel_id, new Set());
        rooms.get(m.channel_id).add(ws);
        ws._channels = ws._channels || new Set();
        ws._channels.add(m.channel_id);
      }
      else if (m.op === 'send' && user) {
        const member = db.prepare(
          'SELECT 1 FROM channel_members WHERE channel_id=? AND user_id=?'
        ).get(m.channel_id, user);
        if (!member) return;
        const id = randId();
        const nonce = Buffer.from(m.nonce, 'base64');
        const ct = Buffer.from(m.ciphertext, 'base64');
        const ts = Date.now();
        db.prepare(
          'INSERT INTO messages (id, channel_id, sender_id, nonce, ciphertext, sent_at) VALUES (?,?,?,?,?,?)'
        ).run(id, m.channel_id, user, nonce, ct, ts);
        const packet = JSON.stringify({
          op: 'msg', id, channel_id: m.channel_id, sender_id: user,
          nonce: m.nonce, ciphertext: m.ciphertext, sent_at: ts,
        });
        for (const peer of (rooms.get(m.channel_id) || [])) {
          if (peer.readyState === 1) peer.send(packet);
        }
      }
    });

    ws.on('close', () => {
      if (!ws._channels) return;
      for (const c of ws._channels) rooms.get(c)?.delete(ws);
    });
  });
}
