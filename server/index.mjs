import Fastify from 'fastify';
import wsPlugin from '@fastify/websocket';
import fastifyStatic from '@fastify/static';
import argon2 from 'argon2';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { db } from './db.mjs';
import { sodium, randId } from './crypto.mjs';
import { attachWs } from './ws.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));

const app = Fastify({ logger: false, disableRequestLogging: true });
await app.register(wsPlugin);
await app.register(fastifyStatic, {
  root: join(__dirname, '..', 'client', 'dist'),
  prefix: '/',
});

app.post('/register', async (req, reply) => {
  const {
    username, passphrase,
    identity_pub, sign_pub,
    wrapped_identity_sec, wrapped_sign_sec,
  } = req.body;
  const exists = db.prepare('SELECT 1 FROM users WHERE username=?').get(username);
  if (exists) return reply.code(409).send({ error: 'taken' });
  const pw_hash = await argon2.hash(passphrase, { type: argon2.argon2id });
  const id = randId();
  db.prepare(`INSERT INTO users
    (id, username, pw_hash, identity_pub, sign_pub, wrapped_identity_sec, wrapped_sign_sec, created_at)
    VALUES (?,?,?,?,?,?,?,?)`).run(
      id, username, pw_hash,
      Buffer.from(identity_pub, 'base64'),
      Buffer.from(sign_pub, 'base64'),
      Buffer.from(wrapped_identity_sec, 'base64'),
      Buffer.from(wrapped_sign_sec, 'base64'),
      Date.now()
    );
  return { id };
});

app.post('/login', async (req, reply) => {
  const { username, passphrase } = req.body;
  const u = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if (!u) return reply.code(401).send({ error: 'bad creds' });
  const ok = await argon2.verify(u.pw_hash, passphrase);
  if (!ok) return reply.code(401).send({ error: 'bad creds' });
  return {
    id: u.id,
    identity_pub: Buffer.from(u.identity_pub).toString('base64'),
    sign_pub: Buffer.from(u.sign_pub).toString('base64'),
    wrapped_identity_sec: Buffer.from(u.wrapped_identity_sec).toString('base64'),
    wrapped_sign_sec: Buffer.from(u.wrapped_sign_sec).toString('base64'),
  };
});

app.get('/user/:username', async (req, reply) => {
  const u = db.prepare('SELECT id, identity_pub, sign_pub FROM users WHERE username=?')
    .get(req.params.username);
  if (!u) return reply.code(404).send({ error: 'nope' });
  return {
    id: u.id,
    identity_pub: Buffer.from(u.identity_pub).toString('base64'),
    sign_pub: Buffer.from(u.sign_pub).toString('base64'),
  };
});

app.post('/channel', async (req) => {
  const { name, created_by, members } = req.body;
  const id = randId();
  db.prepare('INSERT INTO channels (id,name,created_by,created_at) VALUES (?,?,?,?)')
    .run(id, name, created_by, Date.now());
  const stmt = db.prepare(
    'INSERT INTO channel_members (channel_id,user_id,wrapped_channel_key) VALUES (?,?,?)'
  );
  for (const m of members) {
    stmt.run(id, m.user_id, Buffer.from(m.wrapped_key, 'base64'));
  }
  return { id };
});

app.get('/channel/:id/key/:user_id', async (req, reply) => {
  const row = db.prepare(
    'SELECT wrapped_channel_key FROM channel_members WHERE channel_id=? AND user_id=?'
  ).get(req.params.id, req.params.user_id);
  if (!row) return reply.code(404).send({ error: 'nope' });
  return { wrapped_key: Buffer.from(row.wrapped_channel_key).toString('base64') };
});

app.get('/channel/:id/history', async (req) => {
  const rows = db.prepare(
    'SELECT id, sender_id, nonce, ciphertext, sent_at FROM messages WHERE channel_id=? ORDER BY sent_at DESC LIMIT 100'
  ).all(req.params.id);
  return rows.map(r => ({
    id: r.id, sender_id: r.sender_id, sent_at: r.sent_at,
    nonce: Buffer.from(r.nonce).toString('base64'),
    ciphertext: Buffer.from(r.ciphertext).toString('base64'),
  }));
});

app.get('/challenge', async () => ({
  challenge: Buffer.from(sodium.randombytes_buf(32)).toString('base64'),
}));

attachWs(app);
await app.listen({ port: process.env.PORT || 8787, host: '0.0.0.0' });
console.log('privacycord up on :' + (process.env.PORT || 8787));
