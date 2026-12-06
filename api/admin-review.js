const {supa,send,originOK,authorized}=require('./_admin-auth');
module.exports=async function(req,res){
 if(req.method!=='POST')return send(res,405,{error:'Method not allowed.'});
 if(!originOK(req))return send(res,403,{error:'Invalid origin.'});
 try{
  const user=await authorized(req,res);if(!user)return;
  const {id,decision}=req.body||{};
  if(typeof id!=='string'||!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)||!['approved','rejected'].includes(decision))return send(res,400,{error:'Invalid review request.'});
  const r=await supa('/rest/v1/rpc/review_sa_pro',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({p_id:id,p_decision:decision,p_actor:user.id})});
  if(!r.ok){console.error('review RPC HTTP',r.status);return send(res,r.status===409?409:502,{error:'Review could not be completed. The application may no longer be pending.'});}
  const result=await r.json();
  if(!result)return send(res,409,{error:'Only pending applications can be reviewed.'});
  return send(res,200,{ok:true});
 }catch(e){console.error('admin-review',e.name);return send(res,503,{error:'Service temporarily unavailable.'});}
};
