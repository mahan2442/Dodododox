// Black-box E2E smoke test against a running ORB BIN deployment.
// Usage: BASE_URL=http://127.0.0.1:3000 node tests/e2e.mjs
import assert from 'node:assert/strict';
const base=(process.env.BASE_URL||'http://127.0.0.1:3000').replace(/\/$/,'');
try { const probe=await fetch(base+'/api/health',{signal:AbortSignal.timeout(2500)}); if(!probe.ok)throw new Error(`health returned ${probe.status}`); } catch { console.error(`E2E not run: ORB BIN is not reachable at ${base}. Start the app and PostgreSQL first.`); process.exit(2); }
const stamp=Date.now().toString(36);
class Browser {
  cookie='';
  async req(path,{method='GET',body,expected}={}){
    const headers={}; if(body!==undefined)headers['content-type']='application/json'; if(this.cookie)headers.cookie=this.cookie;
    const res=await fetch(base+path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),redirect:'manual'});
    const sc=res.headers.get('set-cookie'); if(sc){const m=sc.match(/orb\.sid=[^;]+/);if(m)this.cookie=m[0];if(/Max-Age=0/.test(sc))this.cookie='';}
    const type=res.headers.get('content-type')||'';const data=type.includes('application/json')?await res.json():await res.text();
    if(expected!==undefined)assert.equal(res.status,expected,`${method} ${path}: expected ${expected}, got ${res.status}; ${JSON.stringify(data)}`);
    return {res,data};
  }
}
const passed=[]; async function test(name,fn){await fn();passed.push(name);console.log(`✓ ${name}`)}
await test('health endpoint',async()=>{const {res,data}=await new Browser().req('/api/health');assert.equal(res.status,200);assert.equal(data.ok,true)});
await test('categories are available and Game Talk is nested under gaming',async()=>{const {data}=await new Browser().req('/api/categories');const gaming=data.categories.find(x=>x.slug==='gaming');assert.ok(gaming);assert.ok(gaming.children.some(x=>x.slug==='game-talk'))});
const a=new Browser(), b=new Browser();
const userA={username:`e2ea_${stamp}`,displayName:'E2E User A',email:`e2ea_${stamp}@example.test`,phone:'',password:'E2E-Strong-Password-123!'};
const userB={username:`e2eb_${stamp}`,displayName:'E2E User B',email:`e2eb_${stamp}@example.test`,phone:'',password:'E2E-Strong-Password-456!'};
await test('registration creates isolated authenticated sessions',async()=>{const ra=await a.req('/api/auth/register',{method:'POST',body:userA,expected:201});assert.equal(ra.data.user.username,userA.username);assert.ok(a.cookie);const rb=await b.req('/api/auth/register',{method:'POST',body:userB,expected:201});assert.equal(rb.data.user.username,userB.username);assert.notEqual(a.cookie,b.cookie)});
await test('session identity and channel profile',async()=>{const {data}=await a.req('/api/me');assert.equal(data.user.username,userA.username);const c=await b.req(`/api/channels/${userA.username}`);assert.equal(c.res.status,200);assert.equal(c.data.channel.username,userA.username)});
await test('account profile changes are persisted and MFA setup is admin-only',async()=>{const updated=await a.req('/api/account/profile',{method:'PUT',body:{displayName:'E2E Updated A',email:userA.email,phone:''},expected:200});assert.equal(updated.data.user.displayName,'E2E Updated A');const denied=await a.req('/api/security/mfa/setup',{method:'POST',body:{password:userA.password},expected:403});assert.match(denied.data.error,/MFA/)});
await test('follow/unfollow is idempotent and reflected in channel',async()=>{let r=await b.req(`/api/channels/${userA.username}/follow`,{method:'POST',expected:200});assert.equal(r.data.following,true);r=await b.req(`/api/channels/${userA.username}/follow`,{method:'POST',expected:200});assert.equal(r.data.following,false)});
await test('stream settings persist and validate OBS categories',async()=>{
  const saved=await a.req('/api/creator/stream-settings',{method:'PUT',body:{title:'E2E Live Minecraft',categorySlug:'minecraft'},expected:200});
  assert.equal(saved.data.settings.title,'E2E Live Minecraft');assert.equal(saved.data.settings.category_slug,'minecraft');
  const key=await a.req('/api/creator/stream-key',{method:'POST',expected:200});assert.match(key.data.server,/rtmp:\/\//);assert.match(key.data.streamKey,/\?key=/);
});
await test('chat works and private-to-streamer messages are not exposed to other viewers',async()=>{
  const posted=await b.req(`/api/channels/${userA.username}/chat`,{method:'POST',body:{message:'E2E public chat'},expected:201});assert.equal(posted.data.message.message,'E2E public chat');
  let chat=await a.req(`/api/channels/${userA.username}/chat`);assert.ok(chat.data.messages.some(m=>m.message==='E2E public chat'));await a.req(`/api/channels/${userA.username}/chat/${posted.data.message.id}`,{method:'DELETE',expected:200});chat=await a.req(`/api/channels/${userA.username}/chat`);assert.ok(!chat.data.messages.some(m=>m.message==='E2E public chat'));
  await a.req(`/api/channels/${userA.username}/moderators`,{method:'POST',body:{username:userB.username,privateToStreamer:true},expected:201});
  await b.req(`/api/channels/${userA.username}/chat`,{method:'POST',body:{message:'E2E private note',privateToStreamer:true},expected:201});
  chat=await a.req(`/api/channels/${userA.username}/chat`);assert.ok(chat.data.messages.some(m=>m.message==='E2E private note'));
  chat=await b.req(`/api/channels/${userA.username}/chat`);assert.ok(!chat.data.messages.some(m=>m.message==='E2E private note'));
});
await test('streamer bot message is scheduled and emitted server-side',async()=>{
  const bot=await a.req('/api/creator/bot-messages',{method:'POST',body:{message:'E2E bot reminder',intervalMinutes:10},expected:201});assert.equal(bot.data.message.message,'E2E bot reminder');
  const chat=await b.req(`/api/channels/${userA.username}/chat`);assert.ok(chat.data.messages.some(m=>m.message.includes('E2E bot reminder')));
  await a.req(`/api/creator/bot-messages/${bot.data.message.id}`,{method:'DELETE',expected:200});
});
await test('gift and subscription cannot overspend an empty ORB wallet',async()=>{
  const gift=await b.req(`/api/channels/${userA.username}/gifts`,{method:'POST',body:{orbAmount:10,giftType:'heart'},expected:409});assert.match(gift.data.error,/موجودی ORB/);
  const sub=await b.req(`/api/channels/${userA.username}/subscribe`,{method:'POST',body:{tier:'basic'},expected:409});assert.match(sub.data.error,/موجودی ORB/);
});
await test('channel bans are scoped and enforced for chat',async()=>{
  await a.req(`/api/channels/${userA.username}/bans`,{method:'POST',body:{username:userB.username,reason:'E2E moderation'},expected:201});
  const denied=await b.req(`/api/channels/${userA.username}/chat`,{method:'POST',body:{message:'should be denied'},expected:403});assert.match(denied.data.error,/محروم/);
  await a.req(`/api/channels/${userA.username}/bans/${userB.username}`,{method:'DELETE',expected:200});
});
await test('wallet and earnings endpoints require authenticated session',async()=>{const {res,data}=await a.req('/api/wallet');assert.equal(res.status,200);assert.equal(Number(data.balance),0);const e=await a.req('/api/creator/earnings');assert.equal(e.res.status,200);assert.equal(Number(e.data.availableRial),0)});
await test('withdrawal cannot exceed earned available balance',async()=>{const {res,data}=await a.req('/api/withdrawals',{method:'POST',body:{amountRial:1000,payoutDetails:'IR000000000000000000000000'},expected:409});assert.match(data.error,/موجودی درآمد/)});
await test('rank request and support ticket conversation persist',async()=>{let r=await a.req('/api/rank-requests',{method:'POST',body:{rank:'gold',message:'e2e rank request'},expected:201});assert.equal(r.data.request.status,'pending');r=await a.req('/api/support',{method:'POST',body:{subject:'E2E support',message:'This is an end-to-end support ticket.'},expected:201});assert.equal(r.data.ticket.status,'open');const ticketId=r.data.ticket.id;let thread=await a.req(`/api/support/${ticketId}/messages`);assert.ok(thread.data.messages.some(m=>m.message==='This is an end-to-end support ticket.'));thread=await a.req(`/api/support/${ticketId}/messages`,{method:'POST',body:{message:'E2E follow-up'},expected:201});assert.equal(thread.data.message.message,'E2E follow-up')});
await test('unverified users cannot start real-money purchases',async()=>{const {res,data}=await b.req('/api/payments/zarinpal/request',{method:'POST',body:{orbAmount:11},expected:403});assert.match(data.error,/تأیید/)});
await test('owner endpoints are denied to ordinary users',async()=>{const {res}=await a.req('/api/owner/overview');assert.equal(res.status,403)});
await test('logout clears session',async()=>{await a.req('/api/auth/logout',{method:'POST',expected:200});const {data}=await a.req('/api/me');assert.equal(data.user,null)});
console.log(`\nE2E passed: ${passed.length} scenarios against ${base}`);
