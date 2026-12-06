const baseUrl = () => process.env.SUPABASE_URL?.replace(/\/$/, '');
const SECRET = () => process.env.SUPABASE_SECRET_KEY;
const PUB = () => process.env.SUPABASE_PUBLISHABLE_KEY;
function send(res, status, body) { res.setHeader('Cache-Control','no-store'); return res.status(status).json(body); }
function originOK(req) { try { const o=new URL(req.headers.origin); return o.protocol==='https:' && o.host===req.headers.host; } catch {return false;} }
function cookies(req) {return Object.fromEntries((req.headers.cookie||'').split(';').map(v=>v.trim().split(/=(.*)/s).slice(0,2)).filter(v=>v.length===2));}
function setSession(res, tokens) {
 const secure='HttpOnly; Secure; SameSite=Strict; Path=/api;';
 res.setHeader('Set-Cookie', [
 `hc_access=${encodeURIComponent(tokens.access_token)}; ${secure} Max-Age=${Math.min(tokens.expires_in||3600,3600)}`,
 `hc_refresh=${encodeURIComponent(tokens.refresh_token)}; ${secure} Max-Age=604800`
 ]);
}
function clearSession(res) {res.setHeader('Set-Cookie',['hc_access=; Path=/api; HttpOnly; Secure; SameSite=Strict; Max-Age=0','hc_refresh=; Path=/api; HttpOnly; Secure; SameSite=Strict; Max-Age=0']);}
async function supa(path, options={}, admin=true) {
 const key=admin?SECRET():PUB();
 if (!baseUrl() || !key) throw new Error('Missing server configuration');
 return fetch(baseUrl()+path,{...options,headers:{'apikey':key,...(admin?{'Authorization':`Bearer ${key}`}:{}),...(options.headers||{})},signal:AbortSignal.timeout(10000)});
}
async function authorized(req,res) {
 let token=cookies(req).hc_access;
 if (!token && cookies(req).hc_refresh) {
  const refresh=await supa('/auth/v1/token?grant_type=refresh_token',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({refresh_token:decodeURIComponent(cookies(req).hc_refresh)})},false);
  if(refresh.ok){const t=await refresh.json();setSession(res,t);token=t.access_token;}
 }
 if(!token) {send(res,401,{error:'Please sign in.'});return null;}
 const me=await supa('/auth/v1/user',{headers:{Authorization:`Bearer ${decodeURIComponent(token)}`}},false);
 if(!me.ok){clearSession(res);send(res,401,{error:'Session expired. Please sign in again.'});return null;}
 const user=await me.json();
 const check=await supa('/rest/v1/admin_users?user_id=eq.'+encodeURIComponent(user.id)+'&role=eq.admin&select=user_id');
 if(!check.ok) {send(res,503,{error:'Cannot verify administrator access.'});return null;}
 const rows=await check.json();
 if(!rows.length){send(res,403,{error:'Administrator access required.'});return null;}
 return user;
}
module.exports={supa,send,originOK,authorized,setSession,clearSession};
