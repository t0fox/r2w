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
