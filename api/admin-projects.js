'use strict';
const {supa,send,authorized}=require('./_admin-auth');
module.exports=async function(req,res){
  if(req.method!=='GET')return send(res,405,{error:'Method not allowed.'});
  try{
    if(!await authorized(req,res))return;
    const r=await supa('/rest/v1/homeowner_projects?select=*&order=created_at.desc&limit=100');
    if(!r.ok)return send(res,502,{error:'Unable to retrieve homeowner projects.'});
    return send(res,200,{projects:await r.json()});
  }catch(e){console.error('admin-projects',e.name);return send(res,503,{error:'Service temporarily unavailable.'});}
};
