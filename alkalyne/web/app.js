const el = s => document.querySelector(s)
let state = {token:null,me:null,ws:null,rooms:[],current:'Lobby',users:[],pcs:{},dcs:{},keys:{priv:null,pub:null}}

async function api(path, method='GET', body) {
  const opts = {method, headers:{'content-type':'application/json'}}
  if (state.token) opts.headers['Authorization'] = 'Bearer '+state.token
  if (body) opts.body = JSON.stringify(body)
  const res = await fetch(path, opts)
  if (res.ok) return res.json()
  const txt = await res.text()
  throw new Error(txt || res.statusText)
}

function showOverlay(v){el('#overlay').style.display = v? 'flex':'none'}
function renderRooms(){const r=el('#room-list');r.innerHTML='';state.rooms.forEach(x=>{const b=document.createElement('button');b.textContent=`${x.name} · ${x.count}`;b.onclick=()=>{state.current=x.name;el('#room-title').textContent=x.name;loadMessages(x.name)};r.appendChild(b)})}
function renderUsers(){const ulist=el('#users-list');ulist.innerHTML='';state.users.forEach(u=>{const b=document.createElement('button');b.textContent=`${u.username}${u.online? ' •':' (off)'}`;b.onclick=()=>startDM(u.username);ulist.appendChild(b)})}
function addMessage(m){const box=el('#messages');const row=document.createElement('div');row.className='message-row';const av=document.createElement('div');av.className='avatar';av.textContent = initials(m.sender);const body=document.createElement('div');body.className='message';const ts = m.timestamp ? new Date(m.timestamp*1000) : new Date();body.innerHTML = `<div class="meta"><span class="user">${escapeHtml(m.sender)}</span><span class="ts">${ts.toLocaleString()}</span></div><div class="body">${escapeHtml(m.text || '')}</div>`;if(m.attachments) m.attachments.forEach(a=>{const ael=document.createElement('a');ael.href=a;ael.textContent='attachment';ael.target='_blank';ael.style.display='block';body.appendChild(ael)});row.appendChild(av);row.appendChild(body);box.appendChild(row);box.scrollTop = box.scrollHeight}
function escapeHtml(s){return String(s).replace(/[&<>\"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;"})[c])}
function initials(name){if(!name) return '?';const parts = name.trim().split(/\s+/);const a = (parts[0]||'')[0]||'';const b = (parts[1]||'')[0]||'';return (a+b).toUpperCase()}
async function refreshMeta() {
  try {
    state.rooms = await api('/api/rooms')
    renderRooms()
    if (state.token) {
      state.users = await api('/api/users')
      renderUsers()
    }
  } catch (e) { console.error('refreshMeta', e) }
}

async function loadMessages(room) {
  try {
    const messages = await api('/api/rooms/'+encodeURIComponent(room)+'/messages')
    const box = el('#messages')
    box.innerHTML = ''
    const r = state.rooms.find(x => x.name === room)
    if (r) r._loaded = messages
    messages.forEach(addMessage)
  } catch (e) { console.error('loadMessages', e) }
}


async function sendMessage(){
  try {
    const text = el('#msg-input').value.trim()
    if (!text) return
    const room = state.current || 'Lobby'
    const body = {room, text}
    const f = el('#file-input').files[0]
    if (f) {
      const fd = new FormData()
      fd.append('file', f)
      const upRes = await fetch('/api/upload', {method: 'POST', headers: {'Authorization': 'Bearer ' + state.token}, body: fd})
      if (!upRes.ok) {
        const t = await upRes.text()
        throw new Error('upload failed: ' + (t || upRes.statusText))
      }
      const up = await upRes.json()
      body.attachments = [up.url]
    }
    const msg = await api('/api/message', 'POST', body)
    addMessage(msg)
    el('#msg-input').value = ''
  } catch (err) {
    console.error('sendMessage error', err)
    alert('Send failed: ' + (err.message || err))
  }
}

async function signup(){
  const u = el('#ai-name').value.trim()
  const p = el('#ai-pass').value
  if (!u || !p) return
  try {
    await genKeysIfMissing()
    await loadOrGenerateKeys()
    const pub = await exportPublicKeyB64()
    const res = await fetch('/api/register', {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({username: u, password: p, pubkey: pub})})
    if (!res.ok) {
      const t = await res.text()
      throw new Error(t || res.statusText)
    }
    const body = await res.json()
    state.token = body.token
    state.me = u
    el('#me').textContent = state.me
    initSocket()
    showOverlay(false)
    await refreshMeta()
  } catch (err) {
    console.error('signup error', err)
    alert('Sign up failed: ' + (err.message || err))
  }
}

async function signin(){const u=el('#ai-name').value.trim();const p=el('#ai-pass').value; if(!u||!p) return;const res = await fetch('/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({username:u,password:p})}).then(r=>r.json());state.token = res.token;state.me = u;el('#me').textContent = state.me;await loadOrGenerateKeys();initSocket();showOverlay(false);await refreshMeta()} 

async function genKeysIfMissing(){if(localStorage.getItem('alk_priv')) return;const kp = await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveKey']);const pub = await crypto.subtle.exportKey('raw', kp.publicKey);const priv = await crypto.subtle.exportKey('pkcs8', kp.privateKey);localStorage.setItem('alk_priv', abToBase64(priv));localStorage.setItem('alk_pub', abToBase64(pub));}

async function loadOrGenerateKeys(){if(localStorage.getItem('alk_priv')){const privRaw = base64ToAb(localStorage.getItem('alk_priv'));const priv = await crypto.subtle.importKey('pkcs8', privRaw, {name:'ECDH',namedCurve:'P-256'}, true, ['deriveKey']);state.keys.priv = priv;const pubRaw = base64ToAb(localStorage.getItem('alk_pub'));state.keys.pub = await crypto.subtle.importKey('raw', pubRaw, {name:'ECDH',namedCurve:'P-256'}, true, []);return}await genKeysIfMissing();await loadOrGenerateKeys()}

async function exportPublicKeyB64(){if(!localStorage.getItem('alk_pub')){await genKeysIfMissing()}return localStorage.getItem('alk_pub')}

function abToBase64(buf){let bin='';new Uint8Array(buf).forEach(b=>bin+=String.fromCharCode(b));return btoa(bin)}
function base64ToAb(b64){const bin = atob(b64);const len = bin.length;const arr = new Uint8Array(len);for(let i=0;i<len;i++) arr[i]=bin.charCodeAt(i);return arr.buffer}

async function initSocket(){if(!state.token) return;state.ws = new WebSocket((location.protocol==='https:'? 'wss':'ws')+'://'+location.host+'/ws?token='+state.token);state.ws.onopen = () => { state.ws.send(JSON.stringify({type: 'presence', data: {status: 'online'}})); el('#me').textContent = state.me; refreshMeta() }
  state.ws.onmessage = async ev => {
    let msg
    try {
      msg = JSON.parse(ev.data)
    } catch (err) {
      console.error('ws parse error', err, ev.data)
      return
    }
    if (msg.type === 'message') {
      const d = msg.data
      cacheRoomMessage(d.room, d)
      if (d.room === state.current) addMessage(d)
    }
    if (msg.type === 'signal') { handleSignal(msg.from, msg.signal) }
    if (msg.type === 'presence') { state.users = state.users.map(u => u.username === msg.user ? Object.assign(u, {online: msg.status === 'online'}) : u); renderUsers() }
  }
  state.ws.onclose = () => { state.ws = null; refreshMeta(); el('#me').textContent = state.me || 'Not signed in' } }

function cacheRoomMessage(room,m){const r = state.rooms.find(x=>x.name===room);if(r){r._loaded = r._loaded||[];r._loaded.push(m)} }

async function startDM(peer){
  if (state.pcs[peer]) return
  const pc = new RTCPeerConnection({iceServers:[{urls:['stun:stun.l.google.com:19302']}]})
  state.pcs[peer] = pc
  const dc = pc.createDataChannel('alkalyne-dm')
  state.dcs[peer] = dc
  dc.onopen = ()=>{console.log('dc open',peer)}
  dc.onmessage = async e=>{
    try {
      const obj = JSON.parse(e.data)
      if (obj.encrypted) {
        const pub = (await api('/api/user/'+peer+'/pubkey')).pubkey
        if (!state.keys.priv) await loadOrGenerateKeys()
        const sk = await deriveShared(state.keys.priv,pub)
        const txt = await decryptMsg(sk,obj.payload.ct,obj.payload.iv)
        addDM(peer, peer, txt)
      } else {
        addDM(peer, peer, obj.payload)
      }
    } catch (err) { console.error('dc.onmessage', err) }
  }
  pc.onicecandidate = e=>{if(e.candidate) state.ws.send(JSON.stringify({type:'signal',data:{to:peer,signal:{type:'candidate',candidate:e.candidate}}}))}
  const offer = await pc.createOffer()
  await pc.setLocalDescription(offer)
  state.ws.send(JSON.stringify({type:'signal',data:{to:peer,signal:{type:'offer',sdp:offer.sdp}}}))
} 

async function handleSignal(from, signal){if(signal.type==='offer'){
  const pc = new RTCPeerConnection({iceServers:[{urls:['stun:stun.l.google.com:19302']}]})
  state.pcs[from]=pc
  pc.ondatachannel = ev=>{
    const dc = ev.channel
    state.dcs[from] = dc
    dc.onmessage = async e=>{
      try {
        const obj = JSON.parse(e.data)
        if (obj.encrypted) {
          const pub = (await api('/api/user/'+from+'/pubkey')).pubkey
          if (!state.keys.priv) await loadOrGenerateKeys()
          const sk = await deriveShared(state.keys.priv,pub)
          const txt = await decryptMsg(sk,obj.payload.ct,obj.payload.iv)
          addDM(from, from, txt)
        } else { addDM(from, from, obj.payload) }
      } catch (err) { console.error('ondatachannel message error', err) }
    }
  }
  pc.onicecandidate = e=>{if(e.candidate) state.ws.send(JSON.stringify({type:'signal',data:{to:from,signal:{type:'candidate',candidate:e.candidate}}}))}
  await pc.setRemoteDescription({type:'offer',sdp:signal.sdp})
  const answer = await pc.createAnswer()
  await pc.setLocalDescription(answer)
  state.ws.send(JSON.stringify({type:'signal',data:{to:from,signal:{type:'answer',sdp:answer.sdp}}}))
} 
  else if(signal.type==='answer'){const pc = state.pcs[from];if(pc) pc.setRemoteDescription({type:'answer',sdp:signal.sdp})}
  else if(signal.type==='candidate'){const pc = state.pcs[from];if(pc) pc.addIceCandidate(signal.candidate)}
}

async function deriveShared(privKey, peerPubB64){const pubRaw = base64ToAb(peerPubB64);const pub = await crypto.subtle.importKey('raw', pubRaw, {name:'ECDH',namedCurve:'P-256'}, true, []);const key = await crypto.subtle.deriveKey({name:'ECDH',public:pub}, privKey, {name:'AES-GCM',length:256}, false, ['encrypt','decrypt']);return key}

async function encryptMsg(key, text){const iv = crypto.getRandomValues(new Uint8Array(12));const enc = new TextEncoder().encode(text);const ct = await crypto.subtle.encrypt({name:'AES-GCM',iv}, key, enc);return {iv:abToBase64(iv.buffer), ct:abToBase64(ct)}}
async function decryptMsg(key, ctB64, ivB64){const ct = base64ToAb(ctB64);const iv = new Uint8Array(base64ToAb(ivB64));const pt = await crypto.subtle.decrypt({name:'AES-GCM',iv}, key, ct);return new TextDecoder().decode(pt)}

function addDM(peer, author, text){const box = el('#messages');const e = document.createElement('div');e.className='message';e.innerHTML = `<div class="meta">DM · ${author}</div><div class="body">${escapeHtml(text)}</div>`;box.appendChild(e);box.scrollTop = box.scrollHeight}

window.addEventListener('error', ev => console.error('Uncaught error', ev.error || ev.message))
window.addEventListener('unhandledrejection', ev => console.error('Unhandled rejection', ev.reason))

async function sendDM(peer, text) {
  try {
    if (!state.dcs[peer]) await startDM(peer)
    const dc = state.dcs[peer]
    if (!dc || dc.readyState !== 'open') { console.warn('DM channel not open'); return }
    if (!state.keys.priv) await loadOrGenerateKeys()
    const pub = (await api('/api/user/'+peer+'/pubkey')).pubkey
    const sk = await deriveShared(state.keys.priv, pub)
    const enc = await encryptMsg(sk, text)
    dc.send(JSON.stringify({encrypted:true,payload:enc}))
    addDM(peer, state.me, text)
  } catch (err) {
    console.error('sendDM error', err)
  }
} 

el('#send').onclick = sendMessage
el('#create-room').onclick = async ()=>{const n = el('#new-room-name').value.trim(); if(!n) return; await api('/api/rooms','POST',{name:n}); await refreshMeta()}
el('#signin').onclick = signin
el('#register').onclick = signup
el('#btn-logout').onclick = async ()=>{ if (state.ws) state.ws.close(); state.ws = null; state.token = null; state.me = null; el('#me').textContent = 'Not signed in'; showOverlay(true); await refreshMeta() }
const _msg = el('#msg-input')
_msg.addEventListener('keydown', e=>{ if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMessage() } })

window.addEventListener('load', async ()=>{showOverlay(true);if(localStorage.getItem('alk_priv')) await loadOrGenerateKeys();const host = location.host;el('#hostinfo').textContent = host;setInterval(refreshMeta,5000)})
