// The charter bus survey is closed. Existing database responses are retained.
export async function onRequestPost(){
 return new Response(JSON.stringify({error:'대절버스 탑승 수요조사가 종료되었습니다. 청첩장의 교통편 변경 안내를 확인해 주세요.'}),{status:410,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'}});
}
