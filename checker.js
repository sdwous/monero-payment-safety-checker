// Monero payment-request safety checker — prototype, 100% client-side, MIT.
// No network, no storage, no keys. Works in browser and Node (for tests).
'use strict';
const B58='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const B58MAP={}; [...B58].forEach((c,i)=>B58MAP[c]=i);
const BLOCK_SIZES=[0,2,3,5,6,7,9,10,11]; // encoded chars per byte-length 0..8
function b58DecodeBlock(str,byteLen){
  let num=0n; for(const c of str){ if(!(c in B58MAP)) throw new Error('invalid base58 character: '+c); num=num*58n+BigInt(B58MAP[c]); }
  const out=new Uint8Array(byteLen);
  for(let i=byteLen-1;i>=0;i--){ out[i]=Number(num&255n); num>>=8n; }
  if(num!==0n) throw new Error('base58 block overflow');
  return out;
}
function moneroBase58Decode(str){
  const full=Math.floor(str.length/11), rem=str.length%11;
  let remBytes=-1; for(let i=0;i<9;i++) if(BLOCK_SIZES[i]===rem) remBytes=i;
  if(remBytes<0) throw new Error('invalid encoded length '+str.length);
  const parts=[];
  for(let i=0;i<full;i++) parts.push(b58DecodeBlock(str.slice(i*11,i*11+11),8));
  if(rem) parts.push(b58DecodeBlock(str.slice(full*11),remBytes));
  const total=parts.reduce((a,p)=>a+p.length,0), out=new Uint8Array(total); let o=0;
  for(const p of parts){ out.set(p,o); o+=p.length; } return out;
}
function b58EncodeBlock(bytes){
  let num=0n; for(const b of bytes) num=(num<<8n)|BigInt(b);
  let s=''; while(num>0n){ s=B58[Number(num%58n)]+s; num/=58n; }
  return s.padStart(BLOCK_SIZES[bytes.length],'1');
}
function moneroBase58Encode(bytes){
  let s=''; for(let i=0;i<bytes.length;i+=8) s+=b58EncodeBlock(bytes.slice(i,i+8)); return s;
}
// Keccak-256 (original Keccak padding 0x01, rate 1088) — BigInt lanes.
const RC=[0x0000000000000001n,0x0000000000008082n,0x800000000000808an,0x8000000080008000n,0x000000000000808bn,0x0000000080000001n,0x8000000080008081n,0x8000000000008009n,0x000000000000008an,0x0000000000000088n,0x0000000080008009n,0x000000008000000an,0x000000008000808bn,0x800000000000008bn,0x8000000000008089n,0x8000000000008003n,0x8000000000008002n,0x8000000000000080n,0x000000000000800an,0x800000008000000an,0x8000000080008081n,0x8000000000008080n,0x0000000080000001n,0x8000000080008008n];
const ROT=[[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]];
const MASK=(1n<<64n)-1n;
const rotl=(x,n)=>n===0?x:(((x<<BigInt(n))|(x>>BigInt(64-n)))&MASK);
function keccakF(s){
  for(let round=0;round<24;round++){
    const C=[],D=[];
    for(let x=0;x<5;x++) C[x]=s[x]^s[x+5]^s[x+10]^s[x+15]^s[x+20];
    for(let x=0;x<5;x++) D[x]=C[(x+4)%5]^rotl(C[(x+1)%5],1);
    for(let x=0;x<5;x++) for(let y=0;y<5;y++) s[x+5*y]^=D[x];
    const B=new Array(25).fill(0n);
    for(let x=0;x<5;x++) for(let y=0;y<5;y++) B[y+5*((2*x+3*y)%5)]=rotl(s[x+5*y],ROT[x][y]);
    for(let x=0;x<5;x++) for(let y=0;y<5;y++) s[x+5*y]=B[x+5*y]^((~B[((x+1)%5)+5*y])&B[((x+2)%5)+5*y])&MASK;
    s[0]^=RC[round];
  }
}
function keccak256(bytes){
  const rate=136, s=new Array(25).fill(0n);
  const padded=[...bytes,0x01]; while(padded.length%rate!==rate-1) padded.push(0); padded.push(0x80);
  for(let off=0;off<padded.length;off+=rate){
    for(let i=0;i<rate;i++){ const lane=Math.floor(i/8); s[lane]^=BigInt(padded[off+i])<<BigInt(8*(i%8)); }
    keccakF(s);
  }
  const out=new Uint8Array(32);
  for(let i=0;i<32;i++) out[i]=Number((s[Math.floor(i/8)]>>BigInt(8*(i%8)))&255n);
  return out;
}
const PREFIXES={18:['mainnet','standard'],19:['mainnet','integrated'],42:['mainnet','subaddress'],
 53:['testnet','standard'],54:['testnet','integrated'],63:['testnet','subaddress'],
 24:['stagenet','standard'],25:['stagenet','integrated'],36:['stagenet','subaddress']};
function validateAddress(addr){
  const r={valid:false,errors:[],warnings:[]};
  if(typeof addr!=='string'||!addr.trim()){ r.errors.push('empty address'); return r; }
  addr=addr.trim(); r.address=addr;
  if(!/^[1-9A-HJ-NP-Za-km-z]+$/.test(addr)) r.errors.push('contains characters outside the Base58 alphabet');
  if(addr.length!==95&&addr.length!==106) r.errors.push('length '+addr.length+' (expected 95 standard/subaddress or 106 integrated) — truncated or extra characters?');
  if(r.errors.length) return r;
  let raw; try{ raw=moneroBase58Decode(addr); }catch(e){ r.errors.push(e.message); return r; }
  const prefix=raw[0], info=PREFIXES[prefix];
  if(!info){ r.errors.push('unknown network/type prefix byte '+prefix); return r; }
  [r.network,r.type]=info;
  const expectLen=r.type==='integrated'?77:69;
  if(raw.length!==expectLen){ r.errors.push('decoded length '+raw.length+', expected '+expectLen+' for '+r.type); return r; }
  const body=raw.slice(0,raw.length-4), sum=raw.slice(raw.length-4), calc=keccak256(body).slice(0,4);
  if(!sum.every((b,i)=>b===calc[i])){ r.errors.push('checksum mismatch — at least one character is wrong or altered'); return r; }
  if(r.network!=='mainnet') r.warnings.push(r.network+' address — do not send mainnet funds to it');
  if(r.type==='integrated') r.warnings.push('integrated address (embeds a payment ID) — confirm the recipient expects one');
  r.valid=true; return r;
}
function parseMoneroUri(uri){
  const r={valid:false,errors:[],warnings:[],fields:{}};
  if(typeof uri!=='string'||!/^monero:/i.test(uri.trim())){ r.errors.push('not a monero: URI'); return r; }
  const rest=uri.trim().slice(7), [addrPart,query='']=rest.split('?');
  r.fields.address=decodeURIComponent(addrPart||'');
  const a=validateAddress(r.fields.address); r.addressCheck=a;
  if(!a.valid) r.errors.push(...a.errors.map(e=>'address: '+e)); r.warnings.push(...a.warnings);
  for(const pair of query.split('&').filter(Boolean)){
    const i=pair.indexOf('='); if(i<0){ r.errors.push('malformed parameter: '+pair); continue; }
    const k=decodeURIComponent(pair.slice(0,i)), v=decodeURIComponent(pair.slice(i+1).replace(/\+/g,' '));
    if(!['tx_amount','recipient_name','tx_description','tx_payment_id'].includes(k)) r.warnings.push('unknown parameter "'+k+'" — ignored by most wallets');
    r.fields[k]=v;
  }
  if(r.fields.tx_amount!==undefined) r.warnings.push(...amountWarnings(r.fields.tx_amount));
  r.valid=r.errors.length===0; return r;
}
function amountWarnings(amount,expected){
  const w=[], s=String(amount).trim();
  if(/^\d+,\d+$/.test(s)) w.push('decimal comma "'+s+'" — in Monero URIs use a decimal point; "'+s.replace(',','.')+'" vs a thousands separator is a classic mix-up');
  const n=Number(s.replace(',','.'));
  if(!isFinite(n)||n<0) w.push('amount is not a valid non-negative number');
  else{
    if(n===0) w.push('amount is zero');
    const dec=(s.split(/[.,]/)[1]||'').length;
    if(dec>12) w.push('more than 12 decimal places — XMR has 12; excess precision will be rounded or rejected');
    if(expected!==undefined&&Number(expected)!==n) w.push('amount '+n+' differs from expected '+expected);
  }
  return w;
}
const SCAM_RULES=[
 [/seed phrase|mnemonic|private key|spend key|view key.*(send|share|give)/i,'seed/key solicitation — no legitimate support or tool ever asks for this'],
 [/double your|send .* (get|receive) .* back|2x your|giveaway/i,'giveaway/doubling language — the classic send-to-receive-more scam'],
 [/urgent|act now|within \d+ (minutes|hours)|account (will be|is) (locked|suspended)/i,'urgency pressure — scammers rush you so you do not verify'],
 [/support (agent|team).*(verify|validate|sync) your wallet|validate your wallet/i,'fake-support wallet-validation lure'],
 [/guaranteed (profit|return)|risk[- ]free (profit|investment)/i,'guaranteed-profit claim']];
function scamWarnings(text){
  const w=[]; if(!text) return w;
  for(const [re,msg] of SCAM_RULES){ const m=text.match(re); if(m) w.push({match:m[0],warning:msg}); }
  const words=text.trim().toLowerCase().split(/\s+/);
  if(words.length>=12&&words.length<=25&&words.every(x=>/^[a-z]+$/.test(x)))
    w.push({match:'(possible seed phrase)',warning:'this looks like a seed phrase — never paste it anywhere; this tool does not store or send it'});
  return w;
}
function compareLookalike(a,b){
  a=(a||'').trim(); b=(b||'').trim();
  const diffs=[]; const n=Math.max(a.length,b.length);
  for(let i=0;i<n;i++) if(a[i]!==b[i]) diffs.push(i);
  return {identical:a===b&&a.length>0,diffPositions:diffs,
    warning:a===b?null:'addresses differ at '+diffs.length+' position(s): '+diffs.slice(0,20).join(', ')+(diffs.length>20?'…':'')+' — check the middle, not only first/last characters'};
}
function checkInput(input,opts={}){
  const text=(input||'').trim(), out={warnings:[],errors:[],scam:scamWarnings(text)};
  if(/^monero:/i.test(text)) out.uri=parseMoneroUri(text);
  else if(/^[1-9A-HJ-NP-Za-km-z]{80,}$/.test(text)) out.address=validateAddress(text);
  if(opts.expectedAmount&&out.uri&&out.uri.fields.tx_amount)
    out.warnings.push(...amountWarnings(out.uri.fields.tx_amount,opts.expectedAmount));
  if(opts.knownAddress&&(out.address||out.uri))
    out.lookalike=compareLookalike(opts.knownAddress,(out.address||{}).address||out.uri.fields.address);
  out.verdict=(out.errors.length||(out.address&&!out.address.valid)||(out.uri&&!out.uri.valid)||out.scam.length)
    ?'problems found — do not pay until resolved':'no problems found in these checks (not a guarantee of safety)';
  return out;
}
const api={validateAddress,parseMoneroUri,amountWarnings,scamWarnings,compareLookalike,checkInput,keccak256,moneroBase58Decode,moneroBase58Encode};
if(typeof module!=='undefined') module.exports=api;
if(typeof window!=='undefined') window.MoneroChecker=api;
