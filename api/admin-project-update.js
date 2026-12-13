'use strict';
const {supa,send,originOK,authorized}=require('./_admin-auth');
const allowed=new Set(['New','Under Review','Approved','In Progress','Completed','Rejected']);
module.exports=async function(req,res){
  if(req.method!=='POST')return send(res,405,{error:'Method not allowed.'});
  try{
    if(!await authorized(req,res))return;
    if(!originOK(req))return send(res,403,{error:'Invalid origin.'});
    const {id,status}=req.body||{};
    if(!Number.isSafeInteger(id)||id<=0||!allowed.has(status))
      return send(res,400,{error:'Invalid project ID or status.'});
    const r=await supa('/rest/v1/homeowner_projects?id=eq.'+id,{
      method:'PATCH',
      headers:{'Content-Type':'application/json','Prefer':'return=representation'},
      body:JSON.stringify({project_status:status})
    });
    if(!r.ok)return send(res,502,{error:'Unable to update project status.'});
    const updated=await r.json();
    if(!Array.isArray(updated)||updated.length!==1)
      return send(res,404,{error:'Project not found.'});
    return send(res,200,{ok:true,project:updated[0]});
  }catch(e){console.error('admin-project-update',e.name);return send(res,503,{error:'Service temporarily unavailable.'});}
};
