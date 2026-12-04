const reply=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'}});
export async function onRequestPost({request,env}){
 if(!env.DB)return reply({error:'설문 DB 연결이 필요합니다.'},503);
 try{
 if(request.headers.get('Origin')!==new URL(request.url).origin)return reply({error:'잘못된 요청입니다.'},403);
 const raw=await request.text();if(raw.length>2048)return reply({error:'잘못된 요청입니다.'},400);
 const {token,ride,count,trip}=JSON.parse(raw);
 if(typeof token!=='string'||!/^[a-f0-9]{32}$/.test(token)||!['yes','no','maybe'].includes(ride)|| (ride!=='no'&&(!Number.isInteger(count)||count<1||count>50||!['round','out','back'].includes(trip))))return reply({error:'선택 항목을 확인해 주세요.'},400);
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS shuttle_responses (id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT UNIQUE NOT NULL, ride TEXT NOT NULL, count INTEGER NOT NULL, trip TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
 await env.DB.prepare("INSERT INTO shuttle_responses(token,ride,count,trip) VALUES(?,?,?,?) ON CONFLICT(token) DO UPDATE SET ride=excluded.ride,count=excluded.count,trip=excluded.trip,updated_at=CURRENT_TIMESTAMP").bind(token,ride,ride==='no'?0:count,ride==='no'?null:trip).run();
 return reply({ok:true});
 }catch(e){console.error('shuttle survey error',e);return reply({error:'저장하지 못했습니다. 잠시 후 다시 시도해 주세요.'},500);}
}