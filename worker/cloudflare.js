// Cloudflare adapter: Google OIDC code flow, PKCE, nonce, signed HttpOnly sessions.
// The underlying application must only receive server-verified platform identity headers.
import core from './index.js';
const enc=new TextEncoder(),dec=new TextDecoder();
const b64u=bytes=>btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const un64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')),c=>c.charCodeAt(0));
const unpack=s=>JSON.parse(dec.decode(un64(s)));
const cleanEmail=s=>typeof s==='string'&&s.length<=320&&/^[^\s@]+@[^\s@]+$/.test(s)?s.trim().toLowerCase():null;
const sessionName='__Host-waterdms-google',flowName='__Host-waterdms-oauth';
const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'};
const result=(s,status=400)=>new Response(s,{status,headers:{...headers,'Content-Type':'text/plain; charset=utf-8'}});
const redirect=(path,...cookies)=>{const h=new Headers({...headers,Location:path});for(const c of cookies)h.append('Set-Cookie',c);return new Response(null,{status:303,headers:h})};
const cookie=(name,value,age)=>name+'='+value+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+age;
const readCookie=(request,name)=>(request.headers.get('Cookie')||'').split(';').map(s=>s.trim()).find(s=>s.startsWith(name+'='))?.slice(name.length+1);
const target=u=>u.searchParams.get('return_to')==='/admin'?'/admin':'/';
const epoch=()=>Math.floor(Date.now()/1000);
const random=()=>b64u(crypto.getRandomValues(new Uint8Array(32)));
const expires=v=>Number.isFinite(v)&&v>epoch();
function configured(env){return env.MIGRATION_READY==='1'&&typeof env.GOOGLE_CLIENT_ID==='string'&&/^[A-Za-z0-9_-]+\.apps\.googleusercontent\.com$/.test(env.GOOGLE_CLIENT_ID)&&typeof env.GOOGLE_CLIENT_SECRET==='string'&&env.GOOGLE_CLIENT_SECRET.length>=16&&typeof env.SESSION_SECRET==='string'&&env.SESSION_SECRET.length>=40&&typeof env.GOOGLE_REDIRECT_URI==='string'&&/^https:\/\/[a-z0-9.-]+\/oauth\/callback$/.test(env.GOOGLE_REDIRECT_URI)}
async function signKey(env){return crypto.subtle.importKey('raw',enc.encode(env.SESSION_SECRET),{name:'HMAC',hash:'SHA-256'},false,['sign','verify'])}
async function signed(value,env){const p=b64u(enc.encode(JSON.stringify(value)));return p+'.'+b64u(await crypto.subtle.sign('HMAC',await signKey(env),enc.encode(p)))}
async function verified(token,env,kind){
 if(!configured(env)||typeof token!=='string'||token.length>4000)return null;
 try{const [p,s,...rest]=token.split('.');if(rest.length||!p||!s||!await crypto.subtle.verify('HMAC',await signKey(env),un64(s),enc.encode(p)))return null;
 const v=unpack(p);return v.kind===kind&&expires(v.exp)?v:null;}catch{return null}
}
export const issueSession=(user,env,exp)=>signed({kind:'session',id:user.id,email:user.email,exp},env);
export async function verifySession(token,env){const v=await verified(token,env,'session');return v&&typeof v.id==='string'&&v.id.length<=300&&cleanEmail(v.email)?{id:v.id,email:v.email}:null}
let keyCache;
export async function verifyGoogle(token,env,nonce,fetcher=fetch){
 if(!configured(env)||typeof token!=='string'||token.length>16000||typeof nonce!=='string'||!nonce)return null;
 try{
  const parts=token.split('.');if(parts.length!==3)return null;
  const [h,p,s]=parts,header=unpack(h),v=unpack(p),now=epoch();
  if(header.alg!=='RS256'||typeof header.kid!=='string'||!['accounts.google.com','https://accounts.google.com'].includes(v.iss)||v.aud!==env.GOOGLE_CLIENT_ID||(v.azp!==undefined&&v.azp!==env.GOOGLE_CLIENT_ID)||!expires(v.exp)||!Number.isFinite(v.iat)||v.iat>now+60||v.iat<now-600||(v.nbf!==undefined&&(!Number.isFinite(v.nbf)||v.nbf>now))||v.nonce!==nonce||v.email_verified!==true||typeof v.sub!=='string'||!v.sub||v.sub.length>255||!cleanEmail(v.email))return null;
  if(!keyCache||keyCache.expires<now||!keyCache.keys.some(x=>x.kid===header.kid)){
   const response=await fetcher('https://www.googleapis.com/oauth2/v3/certs',{redirect:'error'});if(!response.ok)return null;
   const {keys}=await response.json();if(!Array.isArray(keys))return null;
   keyCache={expires:now+300,keys};
  }
  const jwk=keyCache.keys.find(x=>x.kid===header.kid&&x.kty==='RSA');if(!jwk)return null;
  const key=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
  if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,un64(s),enc.encode(h+'.'+p)))return null;
  const email=cleanEmail(v.email);
  return {subject:v.sub,email,authoritative:email.endsWith('@gmail.com')||(typeof v.hd==='string'&&v.hd.toLowerCase()===email.split('@')[1]),expires:v.exp};
 }catch{return null}
}
export async function resolveIdentity(db,identity){
 // A previous binding is immutable and takes priority over mutable email.
 const existing=await db.prepare('SELECT user_id AS id,email FROM saas_google_identity WHERE google_sub=?').bind(identity.subject).first();
 if(existing)return {id:existing.id,email:existing.email};
 const legacy=await db.prepare('SELECT user_id AS id FROM saas_migration_identity WHERE email=? COLLATE NOCASE').bind(identity.email).first();
 // Non-Gmail/non-Workspace Google accounts need separately verified legacy linking.
 if(legacy&&!identity.authoritative)return null;
 const id=legacy?.id||'google:'+identity.subject;
 if(id.length>300)return null;
 await db.prepare('INSERT OR IGNORE INTO saas_google_identity(google_sub,user_id,email,linked_at) VALUES(?,?,?,?)').bind(identity.subject,id,identity.email,new Date().toISOString()).run();
 const saved=await db.prepare('SELECT user_id AS id,email FROM saas_google_identity WHERE google_sub=?').bind(identity.subject).first();
 return saved&&saved.id===id&&saved.email===identity.email?{id,email:identity.email}:null;
}
export async function startFlow(env,path){
 const data={kind:'flow',state:random(),nonce:random(),verifier:random(),path:path==='/admin'?'/admin':'/',exp:epoch()+600};
 const challenge=b64u(await crypto.subtle.digest('SHA-256',enc.encode(data.verifier)));
 const params=new URLSearchParams({client_id:env.GOOGLE_CLIENT_ID,redirect_uri:env.GOOGLE_REDIRECT_URI,response_type:'code',scope:'openid email',state:data.state,nonce:data.nonce,code_challenge:challenge,code_challenge_method:'S256',prompt:'select_account'});
 return redirect('https://accounts.google.com/o/oauth2/v2/auth?'+params,cookie(flowName,await signed(data,env),600));
}
export async function finishFlow(request,env,fetcher=fetch){
 const u=new URL(request.url),flow=await verified(readCookie(request,flowName),env,'flow');
 const clear=cookie(flowName,'',0);
 if(!flow||flow.state!==u.searchParams.get('state')||typeof flow.verifier!=='string'||typeof flow.nonce!=='string'||u.origin+u.pathname!==env.GOOGLE_REDIRECT_URI)return result('Invalid or expired sign-in attempt. Return to the home page and try again.',400);
 const code=u.searchParams.get('code');if(!code||code.length>4096||u.searchParams.has('error'))return result('Sign-in cancelled or unavailable.',401);
 try{
  const response=await fetcher('https://oauth2.googleapis.com/token',{method:'POST',redirect:'error',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({code,client_id:env.GOOGLE_CLIENT_ID,client_secret:env.GOOGLE_CLIENT_SECRET,redirect_uri:env.GOOGLE_REDIRECT_URI,grant_type:'authorization_code',code_verifier:flow.verifier})});
  if(!response.ok)return result('Google sign-in failed. Please try again.',401);
  const tok=await response.json(),identity=await verifyGoogle(tok.id_token,env,flow.nonce,fetcher);
  if(!identity)return result('Google identity could not be verified.',401);
  const user=await resolveIdentity(env.DB,identity);if(!user)return result('Account requires verified support assistance.',409);
  const age=Math.min(8*3600,identity.expires-epoch());if(age<=0)return result('Sign in again.',401);
  return redirect(flow.path==='/admin'?'/admin':'/',clear,cookie(sessionName,await issueSession(user,env,epoch()+age),age));
 }catch{return result('Sign-in temporarily unavailable.',503)}
}
function adaptRequest(request,user){
 const h=new Headers(request.headers);h.delete('oai-authenticated-user-id');h.delete('oai-authenticated-user-email');
 if(user){h.set('oai-authenticated-user-id',user.id);h.set('oai-authenticated-user-email',user.email)}
 return new Request(request,{headers:h});
}
const privacyPage=()=>new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>WaterOp DMS Privacy Notice</title><meta name="robots" content="index,follow"><style>body{font:16px/1.65 system-ui,sans-serif;background:#f4f8fb;color:#14283d;margin:0}main{max-width:720px;margin:auto;padding:3rem 1.25rem}h1,h2{line-height:1.25}a{color:#075dbe}</style></head><body><main><a href="/">WaterOp DMS</a><h1>Privacy notice</h1><p>WaterOp DMS and WaterOp DMS Lite help water distribution businesses maintain their own operational records.</p><h2>Google sign-in</h2><p>We request basic OpenID Connect identity information (your Google account identifier and email address) to authenticate your account, identify your workspace, and protect access. The service does not request access to your Google Drive, Gmail, contacts, or other Google content. A signed secure session cookie keeps you signed in.</p><h2>Business records</h2><p>Records you enter, including customer details, deliveries, bottle balances, workers, payments and expenses, are stored in your business workspace. Tenant access is separated. Authorized platform support administrators may access records for subscription management, troubleshooting and support. Access and operational activity may be logged.</p><h2>Service providers and control</h2><p>Cloudflare hosts the application and database; Google provides authentication. We use the identity information to operate the service. You can sign out at any time and request assistance with access, export, correction, or removal of your account and records using the support contact displayed on the Google sign-in consent screen. Business records and audit records may need to remain available for legitimate operational, security, or recordkeeping needs.</p></main></body></html>`,{status:200,headers:{...headers,'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"}});
export default {async fetch(request,env){
 const u=new URL(request.url);
 if(u.pathname==='/privacy'&&request.method==='GET')return privacyPage();
 if(u.pathname==='/signin-with-chatgpt'||u.pathname==='/login'||u.pathname==='/oauth/callback'){
  if(request.method!=='GET')return result('Method not allowed.',405);
  if(!configured(env))return result('Secure sign-in is not configured.',503);
  if(u.pathname==='/oauth/callback')return finishFlow(request,env);
  if(u.origin!==new URL(env.GOOGLE_REDIRECT_URI).origin)return result('Invalid sign-in origin.',400);
  return startFlow(env,target(u));
 }
 if(u.pathname==='/signout-with-chatgpt'||u.pathname==='/logout'){
  if(request.method!=='GET')return result('Method not allowed.',405);
  return redirect('/',cookie(sessionName,'',0),cookie(flowName,'',0));
 }
 const user=await verifySession(readCookie(request,sessionName),env);
 const resp=await core.fetch(adaptRequest(request,user),env);
 if(!resp.headers.get('Content-Type')?.includes('text/html')||request.method==='HEAD')return resp;
 const body=(await resp.text()).replaceAll('/signin-with-chatgpt','/login').replaceAll('/signout-with-chatgpt','/logout').replaceAll('Sign in with ChatGPT','Sign in with Google').replace('Practice with sample data. No changes to your business.</p>','Practice with sample data. No changes to your business.</p><p class="sub"><a href="/privacy">Privacy notice</a></p>').replace('Sign in with Google to access your business or try the demo.</p>','Sign in with Google to access your business or try the demo.</p><p class="sub"><a href="/privacy">Privacy notice</a></p>');
 return new Response(body,{status:resp.status,headers:resp.headers});
}};
