// Feed a disposable signed release through the same Worker used by the download
// page. Nothing here contacts the network or writes to the production bucket.
import { readFileSync } from 'node:fs'
import { createPublicKey } from 'node:crypto'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import production from '../website/dist/server/index.js'

const [, , directory, pubFile] = process.argv
const read = file => readFileSync(join(directory, file))
const pub = createPublicKey(readFileSync(pubFile)).export({type:'spki',format:'der'}).subarray(-32)
const code = readFileSync('website/src/worker.mjs','utf8').replace('/*ed25519*/',pub.toString('base64'))
const worker = (await import('data:text/javascript;base64,'+Buffer.from(code).toString('base64'))).default
const objects = new Map()
const env = {BUCKET: {
  async get(key) { return objects.get(key) ?? null },
  async put(key, bytes, options) {
    assert.equal(options.onlyIf.etagDoesNotMatch, '*')
    if(objects.has(key)) return null
    const object = {body:bytes, etag:crypto.randomUUID(), json:async()=>JSON.parse(bytes)}
    objects.set(key, object)
    return object
  }
}}
const root = 'https://r2w.example.invalid'
const manifest = JSON.parse(read('r2w.json'))
const asset = 'R2W-Desktop-x64.exe', source = 'r2w-source.tar.xz'
const payload = Buffer.concat([read(asset),read(source)])
const request = () => new Request(root+'/api/publish', {
  method:'POST', body:payload,
  headers:{ 'Content-Length':String(payload.length), 'Content-Type':'application/octet-stream',
    'X-R2W-Manifest':read('r2w.json').toString('base64'),
    'X-R2W-Signature':read('r2w.json.sig').toString('base64') }
})
const get = path => worker.fetch(new Request(root+path),env)
assert.equal((await production.fetch(request(),env)).status,403)
assert.equal(objects.size,0)
assert.equal((await worker.fetch(request(),env)).status,200)
assert.deepEqual(await (await get('/api/release')).json(),manifest)
for(const name of [asset,source,'r2w.json','r2w.json.sig']) {
  for(const path of ['/latest/', '/files/'+manifest.release_id+'/']) {
    const response = await get(path+name)
    assert.equal(response.status,200)
    assert.ok(read(name).equals(Buffer.from(await response.arrayBuffer())),path+name)
  }
}
