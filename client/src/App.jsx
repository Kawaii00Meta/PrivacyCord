import { useEffect, useRef, useState } from 'react';
import { get, set } from 'idb-keyval';
import {
  sodium, deriveWrapKey, wrap, unwrap, newIdentity,
  newChannelKey, encMsg, decMsg, b64, unb64,
} from './crypto.js';
import { api, connectWs } from './api.js';

export default function App() {
  const [me, setMe] = useState(null);
  const [channelId, setChannelId] = useState('');
  const [channelKey, setChannelKey] = useState(null);
  const [msgs, setMsgs] = useState([]);
  const wsRef = useRef(null);

  async function doRegister(username, pass) {
    const salt = sodium.randombytes_buf(sodium.crypto_pwhash_SALTBYTES);
    const wk = await deriveWrapKey(pass, salt);
    const { kx, sg } = newIdentity();
    const wrappedKx = wrap(kx.privateKey, wk);
    const wrappedSg = wrap(sg.privateKey, wk);
    const packedKx = new Uint8Array(salt.length + wrappedKx.length);
    packedKx.set(salt,0); packedKx.set(wrappedKx, salt.length);
    const packedSg = new Uint8Array(salt.length + wrappedSg.length);
    packedSg.set(salt,0); packedSg.set(wrappedSg, salt.length);

    const { id } = await api.register({
      username, passphrase: pass,
      identity_pub: b64(kx.publicKey),
      sign_pub: b64(sg.publicKey),
      wrapped_identity_sec: b64(packedKx),
      wrapped_sign_sec: b64(packedSg),
    });
    await set('me', { id, username });
    setMe({ id, username, kxSec: kx.privateKey, kxPub: kx.publicKey, sgSec: sg.privateKey });
  }

  async function doLogin(username, pass) {
    const u = await api.login(username, pass);
    const unpack = (b64s) => {
      const blob = unb64(b64s);
      return { salt: blob.slice(0, sodium.crypto_pwhash_SALTBYTES),
               body: blob.slice(sodium.crypto_pwhash_SALTBYTES) };
    };
    const { salt, body: kxBlob } = unpack(u.wrapped_identity_sec);
    const { body: sgBlob } = unpack(u.wrapped_sign_sec);
    const wk = await deriveWrapKey(pass, salt);
    const kxSec = unwrap(kxBlob, wk);
    const sgSec = unwrap(sgBlob, wk);
    setMe({ id: u.id, username, kxSec, kxPub: unb64(u.identity_pub), sgSec });
  }

  useEffect(() => {
    if (!me) return;
    const ws = connectWs(me.id, me.sgSec, (m) => {
      if (m.op === 'msg' && channelKey) {
        try {
          const text = decMsg(unb64(m.nonce), unb64(m.ciphertext), channelKey);
          setMsgs(x => [...x, { from: m.sender_id, text, ts: m.sent_at }]);
        } catch {}
      }
    });
    wsRef.current = ws;
    return () => ws.close();
  }, [me, channelKey]);

  async function openChannel(id) {
    const r = await fetch(`/api/channel/${id}/key/${me.id}`);
    const { wrapped_key } = await r.json();
    const key = sodium.crypto_box_seal_open(unb64(wrapped_key), me.kxPub, me.kxSec);
    setChannelKey(key);
    setChannelId(id);
    wsRef.current?.send(JSON.stringify({ op: 'join', channel_id: id }));
    const hist = await api.history(id);
    const decoded = hist.reverse().map(h => {
      try { return { from: h.sender_id, ts: h.sent_at,
        text: decMsg(unb64(h.nonce), unb64(h.ciphertext), key) }; }
      catch { return null; }
    }).filter(Boolean);
    setMsgs(decoded);
  }

  function send(text) {
    const { nonce, ct } = encMsg(text, channelKey);
    wsRef.current.send(JSON.stringify({
      op: 'send', channel_id: channelId,
      nonce: b64(nonce), ciphertext: b64(ct),
    }));
  }

  if (!me) return <AuthView onReg={doRegister} onLogin={doLogin} />;
  return <ChatView me={me} msgs={msgs} onOpen={openChannel} onSend={send} />;
}

function AuthView({ onReg, onLogin }) {
  const [u,setU]=useState(''); const [p,setP]=useState('');
  return (
    <div style={{maxWidth:420,margin:'10vh auto',fontFamily:'system-ui'}}>
      <h1>privacycord</h1>
      <input placeholder="username" value={u} onChange={e=>setU(e.target.value)}/><br/>
      <input placeholder="passphrase" type="password" value={p} onChange={e=>setP(e.target.value)}/><br/>
      <button onClick={()=>onReg(u,p)}>register</button>
      <button onClick={()=>onLogin(u,p)}>login</button>
    </div>
  );
}

function ChatView({ me, msgs, onOpen, onSend }) {
  const [cid,setCid]=useState(''); const [text,setText]=useState('');
  return (
    <div style={{display:'grid',gridTemplateColumns:'220px 1fr',height:'100vh',fontFamily:'system-ui'}}>
      <aside style={{background:'#111',color:'#eee',padding:12}}>
        <div>hi {me.username}</div>
        <input placeholder="channel id" value={cid} onChange={e=>setCid(e.target.value)}/>
        <button onClick={()=>onOpen(cid)}>open</button>
      </aside>
      <main style={{display:'flex',flexDirection:'column'}}>
        <div style={{flex:1,overflow:'auto',padding:12}}>
          {msgs.map((m,i)=>(<div key={i}><b>{m.from.slice(0,6)}</b>: {m.text}</div>))}
        </div>
        <div style={{padding:12,borderTop:'1px solid #ccc'}}>
          <input style={{width:'80%'}} value={text} onChange={e=>setText(e.target.value)}/>
          <button onClick={()=>{onSend(text);setText('');}}>send</button>
        </div>
      </main>
    </div>
  );
}
