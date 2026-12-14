const {test}=require('node:test'), assert=require('node:assert');
const c=require('../checker.js');
const KNOWN='888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H';
function makeAddr(prefix,payloadLen=64){
  const body=new Uint8Array(1+payloadLen); body[0]=prefix;
  for(let i=1;i<body.length;i++) body[i]=(i*37+prefix)%256;
  const full=new Uint8Array(body.length+4); full.set(body); full.set(c.keccak256(body).slice(0,4),body.length);
  return c.moneroBase58Encode(full);
}
test('keccak-256 vectors',()=>{
  const hex=b=>[...b].map(x=>x.toString(16).padStart(2,'0')).join('');
  assert.equal(hex(c.keccak256(new Uint8Array())),'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
});
test('known mainnet address valid',()=>{ const r=c.validateAddress(KNOWN); assert.equal(r.valid,true); assert.equal(r.network,'mainnet'); });
test('one-character mutation rejected (checksum)',()=>{
  const m=KNOWN.slice(0,50)+(KNOWN[50]==='1'?'2':'1')+KNOWN.slice(51);
  assert.equal(c.validateAddress(m).valid,false);
});
test('all networks/types',()=>{
  for(const [p,net,type,len] of [[18,'mainnet','standard',95],[19,'mainnet','integrated',106],[42,'mainnet','subaddress',95],
   [53,'testnet','standard',95],[54,'testnet','integrated',106],[63,'testnet','subaddress',95],
   [24,'stagenet','standard',95],[25,'stagenet','integrated',106],[36,'stagenet','subaddress',95]]){
    const a=makeAddr(p,type==='integrated'?72:64), r=c.validateAddress(a);
    assert.equal(a.length,len,p); assert.equal(r.valid,true,p+' '+JSON.stringify(r));
    assert.equal(r.network,net); assert.equal(r.type,type);
  }
});
test('truncated / bad chars rejected',()=>{
  assert.equal(c.validateAddress(KNOWN.slice(0,94)).valid,false);
  assert.equal(c.validateAddress('0OIl'+KNOWN.slice(4)).valid,false);
  assert.equal(c.validateAddress('').valid,false);
});
test('URI parse + fields',()=>{
  const r=c.parseMoneroUri('monero:'+KNOWN+'?tx_amount=1.5&recipient_name=Alice&tx_description=Coffee');
  assert.equal(r.valid,true); assert.equal(r.fields.tx_amount,'1.5'); assert.equal(r.fields.recipient_name,'Alice');
});
test('URI bad address / unknown param',()=>{
  assert.equal(c.parseMoneroUri('monero:invalid?tx_amount=1').valid,false);
  assert.ok(c.parseMoneroUri('monero:'+KNOWN+'?foo=bar').warnings.some(w=>w.includes('unknown parameter')));
});
test('amount warnings',()=>{
  assert.ok(c.amountWarnings('0').some(w=>w.includes('zero')));
  assert.ok(c.amountWarnings('1,5').some(w=>w.includes('decimal comma')));
  assert.ok(c.amountWarnings('0.1234567890123').some(w=>w.includes('12 decimal')));
  assert.ok(c.amountWarnings('2','1').some(w=>w.includes('differs')));
  assert.equal(c.amountWarnings('1.5','1.5').length,0);
});
test('scam patterns positive/negative',()=>{
  assert.ok(c.scamWarnings('Send 1 XMR, receive 2 back in our giveaway!').length>=1);
  assert.ok(c.scamWarnings('Support agent: please share your seed phrase to validate your wallet').length>=2);
  assert.equal(c.scamWarnings('Payment for invoice 42, thanks').length,0);
});
test('lookalike diff',()=>{
  const b=KNOWN.slice(0,40)+(KNOWN[40]==='1'?'2':'1')+KNOWN.slice(41);
  const r=c.compareLookalike(KNOWN,b); assert.equal(r.identical,false); assert.deepEqual(r.diffPositions,[40]);
  assert.equal(c.compareLookalike(KNOWN,KNOWN).identical,true);
});
test('checkInput verdict wording never says safe',()=>{
  const r=c.checkInput(KNOWN); assert.ok(r.verdict.includes('not a guarantee'));
  assert.ok(c.checkInput('double your coins giveaway').verdict.includes('problems found'));
});
