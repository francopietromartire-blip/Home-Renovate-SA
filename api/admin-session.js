const {supa,send,originOK,authorized,setSession,clearSession}=require('./_admin-auth');
module.exports=async function(req,res){
 try{
  if(req.method==='GET'){const user=await authorized(req,res);return user&&send(res,200,{email:user.email});}
  if(req.method!=='POST')return send(res,405,{error:'Method not allowed.'});
  if(!originOK(req))return send(res,403,{error:'Invalid origin.'});
  if(req.body?.action==='logout'){clearSession(res);return send(res,200,{ok:true});}
  const {email,password}=req.body||{};
  if(typeof email!=='string'||typeof password!=='string'||email.length>254||password.length>300)return send(res,400,{error:'Enter your email and password.'});
  const r=await supa('/auth/v1/token?grant_type=password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email,password})},false);
  if(!r.ok)return send(res,401,{error:'Invalid credentials.'});
  const t=await r.json();
  // Only set a session for an authorized admin, never for any valid Supabase user.
  const check=await supa('/rest/v1/admin_users?user_id=eq.'+encodeURIComponent(t.user.id)+'&role=eq.admin&select=user_id');
  if(!check.ok)return send(res,503,{error:'Unable to verify permissions.'});
  if(!(await check.json()).length)return send(res,403,{error:'Administrator access required.'});
  setSession(res,t);return send(res,200,{email:t.user.email});
 }catch(e){console.error('admin-session',e.name);return send(res,503,{error:'Authentication service unavailable.'});}
};
