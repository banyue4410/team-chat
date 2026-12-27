export function validBase(baseUrl){
  let u; try{u=new URL(baseUrl)}catch{return null}
  if(u.protocol!=='https:')return null;
  const h=u.hostname.toLowerCase();
  if(h==='localhost'||h.endsWith('.local')||h.endsWith('.internal'))return null;
  if(/^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.)/.test(h))return null;
  if(h==='::1'||h.startsWith('['))return null;
  return u.toString().replace(/\/$/,'');
}
export async function proxy(request,path){
  if(request.method!=='POST')return Response.json({error:'POST only'},{status:405});
  let body; try{body=await request.json()}catch{return Response.json({error:'bad json'},{status:400})}
  const base=validBase(body.baseUrl||'');
  if(!base)return Response.json({error:'只允许 https 公网地址'},{status:400});
  if(!body.apiKey)return Response.json({error:'缺少 API Key'},{status:400});
  const payload=path==='chat'?{model:body.model,messages:body.messages,temperature:body.temperature??0.7}:{ };
  const r=await fetch(base+(path==='chat'?'/chat/completions':'/models'),{
    method:path==='chat'?'POST':'GET',
    headers:{'Authorization':'Bearer '+body.apiKey,'Content-Type':'application/json'},
    body:path==='chat'?JSON.stringify(payload):undefined
  });
  const text=await r.text();
  return new Response(text,{status:r.status,headers:{'Content-Type':'application/json'}});
}
