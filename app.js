'use strict';
const $=s=>document.querySelector(s),S=crypto.subtle,enc=new TextEncoder(),dec=new TextDecoder(),ls=localStorage,root=document.documentElement;
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))),unb=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0)),rnd=n=>crypto.getRandomValues(new Uint8Array(n));
const cfg=()=>JSON.parse(ls.c||'null'),RSA={name:'RSA-OAEP',hash:'SHA-256'};
let stage='boot',pin='',busy=false,pinRes,patRes,buf='',idle;
// ---- crypto: PIN hash, key wrap (PIN+pattern), hybrid RSA/AES entries
const base=async s=>S.importKey('raw',enc.encode(s),'PBKDF2',false,['deriveBits','deriveKey']);
const P=salt=>({name:'PBKDF2',salt,iterations:310000,hash:'SHA-256'});
const hashPin=async(p,s)=>b64(await S.deriveBits(P(s),await base('p'+p),256));
const wrapKey=async(x,s)=>S.deriveKey(P(s),await base('k'+x),{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
const checkPin=async p=>{const c=cfg();return await hashPin(p,unb(c.ps))===c.ph};
const db=new Promise(r=>{const q=indexedDB.open('folio',1);q.onupgradeneeded=()=>q.result.createObjectStore('e',{keyPath:'id'});q.onsuccess=()=>r(q.result)});
const tx=async(m,f)=>{const d=await db;return new Promise((res,rej)=>{const t=d.transaction('e',m),q=f(t.objectStore('e'));t.oncomplete=()=>res(q&&q.result);t.onerror=()=>rej(t.error)})};
async function addEntry(text){const pub=await S.importKey('spki',unb(cfg().pub),RSA,false,['encrypt']),ak=await S.generateKey({name:'AES-GCM',length:256},true,['encrypt']),iv=rnd(12);
 const ct=await S.encrypt({name:'AES-GCM',iv},ak,enc.encode(JSON.stringify({t:text,d:Date.now()})));
 const k=await S.encrypt({name:'RSA-OAEP'},pub,await S.exportKey('raw',ak));
 await tx('readwrite',s=>s.put({id:b64(rnd(9)),k:b64(k),iv:b64(iv),ct:b64(ct)}))}
// ---- ui helpers
const show=id=>{document.querySelectorAll('.view').forEach(v=>v.classList.toggle('on',v.id==='v-'+id));bump()};
const shake=()=>{const b=document.querySelector('.view.on .box');if(!b)return;b.classList.remove('sh');void b.offsetWidth;b.classList.add('sh')};
const toast=t=>{const e=$('#ts');e.textContent=t;e.classList.add('on');clearTimeout(e.h);e.h=setTimeout(()=>e.classList.remove('on'),2200)};
const setT=t=>{root.dataset.theme=t;ls.t=t;$('meta[name=theme-color]').content=t==='dark'?'#0c1016':'#f2f3f6'};
setT(ls.t||(matchMedia('(prefers-color-scheme:light)').matches?'light':'dark'));$('#th').onclick=()=>setT(root.dataset.theme==='dark'?'light':'dark');
const tick=()=>{const n=new Date(),t=n.toLocaleTimeString([],{timeStyle:'short'}),d=n.toLocaleDateString([],{dateStyle:'full'});$('#hc').textContent=t;$('#hd').textContent=d;$('#wd').textContent=d;$('#wt').textContent=t};setInterval(tick,15000);tick();
// ---- lockout (shared by PIN, pattern, face)
const wait=()=>Math.ceil(Math.max(0,(+ls.u||0)-Date.now())/1000);
const fail=()=>{const n=(+ls.n||0)+1;ls.n=n;if(n>=5)ls.u=Date.now()+Math.min(2**(n-5)*30000,3600000);shake()},ok=()=>{ls.n=0};
// ---- PIN pad
[...'123456789','','0','b'].forEach(k=>{const e=document.createElement(k?'button':'span');if(k){e.textContent=k==='b'?'⌫':k;e.onpointerdown=ev=>{ev.preventDefault();key(k)}}$('#kp').append(e)});
const paint=()=>document.querySelectorAll('#dots i').forEach((d,i)=>d.classList.toggle('f',i<buf.length));
function askPin(t,s=''){$('#pt').textContent=t;$('#ps').textContent=s;buf='';paint();show('pin');return new Promise(r=>pinRes=r)}
function key(k){if(!pinRes||!$('#v-pin').classList.contains('on'))return;if(wait()){$('#ps').textContent=`Try again in ${wait()}s`;shake();return}
 if(k==='b')buf=buf.slice(0,-1);else if(buf.length<4)buf+=k;paint();navigator.vibrate?.(6);
 if(buf.length===4){const r=pinRes,b=buf;pinRes=null;setTimeout(()=>r(b),160)}}
addEventListener('keydown',e=>{if(/^\d$/.test(e.key))key(e.key);else if(e.key==='Backspace')key('b')});
// ---- pattern pad
const pat=$('#pat'),cv=$('#cv'),cx=cv.getContext('2d'),dots=[...document.querySelectorAll('.d')];let sel=[],cur=null,drawing=false;
const pts=()=>{const r=cv.getBoundingClientRect();return dots.map(d=>{const b=d.getBoundingClientRect();return[b.left+b.width/2-r.left,b.top+b.height/2-r.top]})};
function render(){const r=cv.getBoundingClientRect(),dp=devicePixelRatio,p=pts();cv.width=r.width*dp;cv.height=r.height*dp;cx.setTransform(dp,0,0,dp,0,0);cx.strokeStyle=getComputedStyle(root).getPropertyValue('--ac');cx.lineWidth=4;cx.lineCap=cx.lineJoin='round';cx.beginPath();sel.forEach((i,k)=>k?cx.lineTo(...p[i]):cx.moveTo(...p[i]));if(cur&&sel.length&&drawing)cx.lineTo(...cur);cx.stroke();dots.forEach((d,i)=>d.classList.toggle('s',sel.includes(i)))}
function askPattern(t,s='',c=false){$('#at').textContent=t;$('#as').textContent=s;$('#cn').hidden=!c;sel=[];show('pat');setTimeout(render,60);return new Promise(r=>patRes=r)}
$('#cn').onclick=()=>{const r=patRes;patRes=null;r&&r(null)};
function mv(e){const r=cv.getBoundingClientRect();cur=[e.clientX-r.left,e.clientY-r.top];pts().forEach((p,i)=>{if(!sel.includes(i)&&Math.hypot(p[0]-cur[0],p[1]-cur[1])<36){sel.push(i);navigator.vibrate?.(6)}});render()}
pat.onpointerdown=e=>{if(!patRes)return;pat.setPointerCapture(e.pointerId);sel=[];drawing=true;mv(e)};
pat.onpointermove=e=>drawing&&mv(e);
pat.onpointerup=pat.onpointercancel=()=>{if(!drawing)return;drawing=false;render();const s=sel.join('');
 if(s.length<4){$('#as').textContent='Connect at least 4 dots';shake();setTimeout(()=>{sel=[];render()},300);return}
 const r=patRes;patRes=null;setTimeout(()=>{sel=[];render()},300);r(s)};
// ---- face (WebAuthn platform authenticator = device Face ID / face unlock)
const enroll=async()=>b64((await navigator.credentials.create({publicKey:{challenge:rnd(32),rp:{name:'Folio'},user:{id:rnd(16),name:'owner',displayName:'Owner'},pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],authenticatorSelection:{authenticatorAttachment:'platform',userVerification:'required'},timeout:60000}})).rawId);
async function faceCheck(){const c=cfg();if(!c.cred){const p=await askPin('Confirm PIN');return await checkPin(p)}
 try{await navigator.credentials.get({publicKey:{challenge:rnd(32),allowCredentials:[{type:'public-key',id:unb(c.cred),transports:['internal']}],userVerification:'required',timeout:60000}});return true}catch{return false}}
async function face(){if(stage!=='home'||busy||wait())return;busy=true;$('#fc').classList.add('on');const good=await faceCheck();$('#fc').classList.remove('on');busy=false;
 if(good){ok();write()}else{home();fail()}}
// ---- flow
function home(){stage='home';show('home');tick()}
function write(){stage='write';show('write');tick()}
const upd=()=>{const t=$('#txt').value.trim();$('#sv').disabled=!t;$('#wc').textContent=t?t.split(/\s+/).length+' words':''};
$('#txt').oninput=upd;
$('#sv').onclick=async()=>{const t=$('#txt').value.trim();if(!t)return;$('#sv').disabled=true;await addEntry(t);$('#txt').value='';upd();toast('Entry saved · '+new Date().toLocaleString([],{dateStyle:'medium',timeStyle:'short'}))};
async function lock(){if(stage==='lock')return;stage='lock';pin='';$('#txt').value='';$('#list').replaceChildren();upd();let m='';
 for(;;){const p=await askPin('Enter PIN',m);if(await checkPin(p)){ok();pin=p;return home()}fail();m=wait()?`Try again in ${wait()}s`:'Incorrect PIN'}}
// long press (hold, then release) on the welcome screen
let t0=0,x0=0,y0=0;const H=$('#v-home');
H.onpointerdown=e=>{t0=Date.now();x0=e.clientX;y0=e.clientY};
H.onpointerup=e=>{if(t0&&Date.now()-t0>=800&&Math.hypot(e.clientX-x0,e.clientY-y0)<16)face();t0=0};H.onpointercancel=()=>t0=0;
// swipe down on the writing screen
function swipe(el,cb){let sx,sy,st,skip;const a=(x,y,t)=>{sx=x;sy=y;st=Date.now();skip=t===$('#txt')&&$('#txt').scrollTop>0},b=(x,y)=>{const dy=y-sy;if(dy>120&&Math.abs(x-sx)<dy*.5&&Date.now()-st<650&&!skip)cb()};
 el.addEventListener('touchstart',e=>a(e.touches[0].clientX,e.touches[0].clientY,e.target),{passive:true});el.addEventListener('touchend',e=>b(e.changedTouches[0].clientX,e.changedTouches[0].clientY),{passive:true});
 el.addEventListener('mousedown',e=>a(e.clientX,e.clientY,e.target));el.addEventListener('mouseup',e=>b(e.clientX,e.clientY))}
swipe($('#v-write'),()=>read());
async function unlockKey(){for(let m='';;){if(wait()){toast(`Locked. Try again in ${wait()}s`);return null}
 const p=await askPattern('Verify pattern',m,true);if(!p)return null;
 try{const c=cfg(),k=await wrapKey(pin+'|'+p,unb(c.s));return await S.importKey('pkcs8',await S.decrypt({name:'AES-GCM',iv:unb(c.iv)},k,unb(c.wp)),RSA,false,['decrypt'])}catch{fail();m='Incorrect pattern'}}}
async function read(){if(stage!=='write')return;stage='auth';const priv=await unlockKey();if(!priv){if(stage==='auth')write();return}ok();
 const out=[];for(const r of await tx('readonly',s=>s.getAll())){try{const ak=await S.importKey('raw',await S.decrypt({name:'RSA-OAEP'},priv,unb(r.k)),'AES-GCM',false,['decrypt']);out.push({id:r.id,...JSON.parse(dec.decode(await S.decrypt({name:'AES-GCM',iv:unb(r.iv)},ak,unb(r.ct))))})}catch{}}
 if(stage!=='auth')return;out.sort((a,b)=>b.d-a.d);const L=$('#list');L.replaceChildren();
 if(!out.length){const p=document.createElement('p');p.className='sub';p.textContent='No entries yet. Write one and save it.';L.append(p)}
 out.forEach((o,i)=>{const a=document.createElement('article'),h=document.createElement('header'),d=document.createElement('time'),x=document.createElement('button'),p=document.createElement('p');
  a.className='card';a.style.animationDelay=Math.min(i,10)*45+'ms';d.textContent=new Date(o.d).toLocaleString([],{dateStyle:'full',timeStyle:'short'});x.className='lnk';x.textContent='Delete';p.textContent=o.t;
  x.onclick=async e=>{e.stopPropagation();if(x.dataset.c){await tx('readwrite',s=>s.delete(o.id));a.classList.add('out');setTimeout(()=>a.remove(),320)}else{x.dataset.c=1;x.textContent='Tap again to delete';setTimeout(()=>{delete x.dataset.c;x.textContent='Delete'},3000)}};
  a.onclick=()=>a.classList.toggle('open');h.append(d,x);a.append(h,p);L.append(a)});stage='read';show('read')}
$('#cl').onclick=()=>{$('#list').replaceChildren();write()};
// ---- auto-lock
const bump=()=>{clearTimeout(idle);if(!['lock','setup','boot'].includes(stage))idle=setTimeout(lock,90000)};
['pointerdown','keydown','touchstart'].forEach(e=>addEventListener(e,bump,{passive:true}));
document.addEventListener('visibilitychange',()=>{if(document.hidden&&!busy&&!['setup','boot'].includes(stage))lock()});
addEventListener('contextmenu',e=>e.preventDefault());
// ---- first-run setup
async function setup(){stage='setup';let a,b,p,q,m='Choose 4 digits';
 do{a=await askPin('Create PIN',m);b=await askPin('Confirm PIN');m='PINs did not match'}while(a!==b);m='Connect at least 4 dots';
 do{p=await askPattern('Draw a pattern',m);q=await askPattern('Confirm pattern');m='Patterns did not match'}while(p!==q);
 const sup=window.PublicKeyCredential&&await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().catch(()=>false);
 const cred=await new Promise(res=>{$('#be').hidden=!sup;show('bio');$('#be').onclick=async()=>{try{res(await enroll())}catch{$('#bm').textContent='Face unlock could not be enabled. Try again.'}};$('#bs').onclick=()=>res(null)});
 $('#fc').classList.add('on');const salt=rnd(16),iv=rnd(12),ps=rnd(16),kp=await S.generateKey({...RSA,modulusLength:2048,publicExponent:new Uint8Array([1,0,1])},true,['encrypt','decrypt']);
 const wp=await S.encrypt({name:'AES-GCM',iv},await wrapKey(a+'|'+p,salt),await S.exportKey('pkcs8',kp.privateKey));
 ls.c=JSON.stringify({ps:b64(ps),ph:await hashPin(a,ps),s:b64(salt),iv:b64(iv),wp:b64(wp),pub:b64(await S.exportKey('spki',kp.publicKey)),cred});
 $('#fc').classList.remove('on');stage='boot';lock()}
navigator.storage?.persist?.();
if('serviceWorker' in navigator)navigator.serviceWorker.register('sw.js');
cfg()?lock():setup();
