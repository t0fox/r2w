// AGPL-3.0-only. The build inserts local resources and the public verification key.
const resources = /*assets*/{}
const publicKey = '/*ed25519*/'
const tag = /^r2w-\d{8}-\d{4}-[a-f0-9]{7}-\d+(-\d+)?$/
const sha = /^[a-f0-9]{64}$/
const exe = 'R2W-Desktop-x64.exe', source = 'r2w-source.tar.xz'
const decode = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0))
const utf8 = new TextDecoder('utf-8',{fatal:true})
const digest = async data => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',data)),x=>x.toString(16).padStart(2,'0')).join('')
function response(data, type='text/plain; charset=utf-8', status=200, name) {
  const headers = {
    'content-type':type, 'cache-control':'no-store', 'x-content-type-options':'nosniff',
    'referrer-policy':'no-referrer',
    'content-security-policy':"default-src 'self'; base-uri 'none'; form-action 'none'; font-src 'self' data:; object-src 'none'"
  }
  if(name) headers['content-disposition']='attachment; filename="'+name+'"'
  return new Response(data,{status,headers})
}
const fail = code => response(null, 'text/plain', code)
const validSize = size => Number.isSafeInteger(size) && size > 0 && size <= 32*1024*1024
function newer(a,b){
  const old = b.split('.').map(Number)
  for(const [i,n] of a.split('.').map(Number).entries()) if(n!==old[i])return n>old[i]
  return false
}
async function publish(request,bucket){
  const body=request.headers.get('x-r2w-manifest'), signature=request.headers.get('x-r2w-signature')
  if(!body || body.length>5464 || signature?.length!==88) return fail(403)
  let m
  try {
    const data=decode(body)
    const key=await crypto.subtle.importKey('raw',decode(publicKey),'Ed25519',false,['verify'])
    if(data.length>4096 || !await crypto.subtle.verify('Ed25519',key,decode(signature),data)) return fail(403)
    m=JSON.parse(utf8.decode(data))
  } catch { return fail(403) }
  if(m.product!=='io.github.t0fox.r2w'||m.target!=='x86_64-pc-windows-msvc'||
     !/^(0|[1-9]\d{0,4})(\.(0|[1-9]\d{0,4})){2}$/.test(m.version)|| !tag.test(m.release_id)||
     typeof m.notes!=='string'|| !Number.isFinite(Date.parse(m.date))||
     !sha.test(m.sha256)|| !sha.test(m.source_sha256)|| !validSize(m.size)||!validSize(m.source_size)||
     Number(request.headers.get('content-length'))!==m.size+m.source_size) return fail(400)
  const latest = await bucket.get('latest'), last = latest && await latest.json()
  if(last && !newer(m.version,last.m.version)) return last.body===body ? response('OK') : fail(409)
  const bytes=new Uint8Array(await request.arrayBuffer())
  const installer=bytes.subarray(0,m.size), sources=bytes.subarray(m.size)
  if(bytes.length!==m.size+m.source_size || await digest(installer)!==m.sha256 ||
     await digest(sources)!==m.source_sha256) return fail(422)
  const entry=JSON.stringify({m,body,signature})
  const prefix=m.release_id+'/'
  const create={onlyIf:{etagDoesNotMatch:'*'}}
  await Promise.all([bucket.put(m.sha256,installer,create),bucket.put(m.source_sha256,sources,create)])
  const frozen=await bucket.put(prefix+'index',entry,create)
  if(!frozen && (await (await bucket.get(prefix+'index')).json()).body!==body) return fail(409)
  const saved=await bucket.put('latest',entry,latest ? {onlyIf:{etagMatches:latest.etag}} : create)
  return saved ? response('OK') : fail(409)
}
export default {
  async fetch(request,env){
    const path=new URL(request.url).pathname
    if(request.method==='POST' && path==='/api/publish')return publish(request,env.BUCKET)
    if(!['GET','HEAD'].includes(request.method))return fail(405)
    const head=request.method==='HEAD'
    if(Object.hasOwn(resources,path)){
      const [type,data]=resources[path]
      return response(head?null:decode(data),type)
    }
    const match=path.match(/^\/(latest|files\/([^/]+))\/([^/]+)$/)
    if(path!=='/api/release' && (!match || (match[2] && !tag.test(match[2]))))return fail(404)
    const obj=await env.BUCKET.get(match?.[2] ? match[2]+'/index':'latest')
    const entry=obj && await obj.json()
    if(!match)return response(head?null:JSON.stringify(entry?.m??null),'application/json')
    if(!entry) return fail(404)
    const name=match[3]
    if(name==='r2w.json')return response(head?null:decode(entry.body),'application/json')
    if(name==='r2w.json.sig')return response(head?null:decode(entry.signature),'application/octet-stream',200,name)
    if(name!==exe && name!==source)return fail(404)
    const key=name===exe?entry.m.sha256:entry.m.source_sha256
    const file=await (head?env.BUCKET.head(key):env.BUCKET.get(key))
    return file ? response(head?null:file.body,'application/octet-stream',200,name) : fail(404)
  }
}
