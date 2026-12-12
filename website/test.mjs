import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {createHash,generateKeyPairSync,sign} from 'node:crypto'
import production from './dist/server/index.js'
const origin='https://example.test'
const {publicKey,privateKey}=generateKeyPairSync('ed25519')
const key=publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64')
const script=readFileSync('src/worker.mjs','utf8').replace('/*ed25519*/',key)
const {default:mock}=await import('data:text/javascript;base64,'+Buffer.from(script).toString('base64'))
const store=new Map()
const env={BUCKET:{
  async get(name){return store.get(name)??null},
  async put(name,body,{onlyIf:c}){
    if(c.etagDoesNotMatch==='*'&&store.has(name))return null
    if(c.etagMatches&&store.get(name)?.etag!==c.etagMatches)return null
    const saved={etag:crypto.randomUUID(),body,json:()=>JSON.parse(body)}
    store.set(name,saved)
    return saved
  }
}}
const get=path=>mock.fetch(new Request(origin+path),env)
const hash=v=>createHash('sha256').update(v).digest('hex')
const m={product:'io.github.t0fox.r2w',target:'x86_64-pc-windows-msvc',version:'0.1.9',size:3,source_size:3,
  sha256:hash('exe'),source_sha256:hash('src'),date:'2026-01-01',notes:'Обновление.',release_id:'r2w-20260101-0000-abc1234-12'}
const payload=(v=m,body='exesrc',sig)=>{
  const raw=Buffer.from(JSON.stringify(v))
  return new Request(origin+'/api/publish',{method:'POST',headers:{'content-length':String(body.length),
    'x-r2w-manifest':raw.toString('base64'),'x-r2w-signature':sig??sign(null,raw,privateKey).toString('base64')},body})
}
const send=async(...args)=>(await mock.fetch(payload(...args),env)).status
assert.match(await (await production.fetch(new Request(origin+'/'),env)).text(),/aria-disabled="true"/)
assert.equal(await (await get('/api/release')).json(),null)
assert.equal((await get('/latest/R2W-Desktop-x64.exe')).status,404)
assert.equal((await production.fetch(payload(),env)).status,403)
assert.equal(await send(m,undefined,Buffer.alloc(64).toString('base64')),403)
assert.equal(await send({...m,target:'linux'}),400)
assert.equal(await send(m,'exesRc'),422)
assert.equal(await send(m,'exEsrc'),422)
assert.equal(store.size,0)
assert.equal(await send(),200)
assert.equal(await send(),200)
assert.equal(await send({...m,version:'0.1.8'}),409)
assert.equal(await send({...m,version:'0.1.10'}),409)
assert.equal(await send({...m,version:'0.1.10',release_id:m.release_id+'-2'}),200)
assert.equal((await (await get('/api/release')).json()).version,'0.1.10')
assert.deepEqual(await (await get('/files/'+m.release_id+'/r2w.json')).json(),m)
assert.equal(await (await get('/latest/R2W-Desktop-x64.exe')).text(),'exe')
assert.equal(await (await get('/latest/r2w-source.tar.xz')).text(),'src')
assert.equal((await (await get('/latest/r2w.json.sig')).arrayBuffer()).byteLength,64)
console.log('Download page, signed uploads, manifest, sources, version ordering and rejection checks passed')

// Проверяем кнопку загрузки Pages и состояние страницы после отзыва выпуска.
{
  const {runInNewContext}=await import('node:vm')
  const nodes=new Map()
  function element(id){
    if (!nodes.has(id)) nodes.set(id,{
      hidden:true, querySelector:element,
      setAttribute(k,v){this[k]=v},removeAttribute(k){delete this[k]}
    })
    return nodes.get(id)
  }
  let release=null, reload
  const env={
    document:{documentElement:{hasAttribute:name=>name==='data-pages'},getElementById:element,
      querySelector:element,querySelectorAll:()=>[],addEventListener:()=>{}},
    setInterval:fn=>{reload=fn},AbortSignal,
    fetch:async path=>{
      assert.equal(path,'./release.json')
      return {ok:true,json:async()=>release}
    }
  }
  await runInNewContext(readFileSync('src/page.js','utf8'),env)
  assert.equal(element('download').href,undefined)
  assert.equal(element('download')['aria-disabled'],'true')
  release={...m,portable_size:7,portable_sha256:hash('standalone')}
  await reload()
  assert.equal(element('download').href,'https://github.com/t0fox/r2w/releases/download/'+m.release_id+'/R2W.exe')
  assert.equal(element('code').textContent,release.portable_sha256)
  assert.equal(element('release').hidden,false)
  release={...release,channel:'preview',release_id:'v0.1.9-preview.1'}
  await reload()
  assert.equal(element('download').href,'./downloads/v0.1.9-preview.1/R2W.exe')
  assert.equal(element('mirror').href,'https://github.com/t0fox/r2w/releases/download/v0.1.9-preview.1/R2W.exe')
  assert.equal(element('proof').href,'./downloads/v0.1.9-preview.1/R2W.sigstore.json')
  assert.equal(element('manifest').href,'./downloads/v0.1.9-preview.1/SHA256SUMS')
  assert.match(element('status').textContent,/Тестовая/)
  const preview=release
  for(const delta of [{version:'1.0.0'},{release_id:'../v0.1.9-preview.1'},{portable_size:0},{portable_sha256:'invalid'}]){
    release={...preview,...delta}
    await reload()
    assert.equal(element('download').href,undefined)
    assert.equal(element('mirror').href,undefined)
  }
  release=preview
  await reload()
  release=null
  await reload()
  assert.equal(element('download').href,undefined)
  assert.equal(element('release').hidden,true)
  console.log('Pages portable link, digest and withdrawal passed')
}
