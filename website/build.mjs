import {readFileSync,writeFileSync,mkdirSync,copyFileSync,rmSync} from 'node:fs'
import {createPublicKey} from 'node:crypto'
const read = path => readFileSync(path,'utf8')
const assets = {}
function add(path,type,data) {
  assets[path]=[type,Buffer.from(data).toString('base64')]
}
const icon=read('src/favicon.svg')
add('/favicon.svg','image/svg+xml',icon)
add('/','text/html; charset=utf-8',read('src/index.html').replace('<!--icon-->',icon.match(/<path [^>]+>/)[0].replace('url(#loop)','url(#tint)')))
for(const name of ['page.js','motion.js'])add('/'+name,'text/javascript; charset=utf-8',read('src/'+name))
let css=''
for(const family of ['Manrope','Unbounded'])for(const subset of ['latin','cyrillic']){
  const name=family.toLowerCase(), range=subset==='latin'?'U+0000-024F,U+2000-206F':'U+0400-052F,U+2116'
  const font=readFileSync('fonts/'+name+'-'+subset+'.woff2').toString('base64')
  css+='@font-face{font-family:'+family+';font-weight:200 900;font-display:swap;src:url(data:font/woff2;base64,'+font+') format("woff2");unicode-range:'+range+'}\n'
}
add('/style.css','text/css; charset=utf-8',css+read('src/style.css'))
add('/LICENSE','text/plain; charset=utf-8',read('LICENSE')+'\n'+read('fonts/OFL-manrope.txt')+'\n'+read('fonts/OFL-unbounded.txt'))
const key=createPublicKey(read('release-public.pem')).export({format:'der',type:'spki'}).subarray(-32).toString('base64')
const worker=read('src/worker.mjs').replace('/*assets*/{}',()=>JSON.stringify(assets)).replace('/*ed25519*/',key)
mkdirSync('dist/server',{recursive:true})
mkdirSync('dist/.openai',{recursive:true})
writeFileSync('dist/server/index.js', worker)
copyFileSync('.openai/hosting.json','dist/.openai/hosting.json')

// Самостоятельный статический экспорт без зависимости от прежнего обработчика.
if (process.argv.includes('--pages')) {
  const out = 'dist/pages'
  rmSync(out,{recursive:true,force:true})
  mkdirSync(out,{recursive:true})
  for(const [path,[,data]] of Object.entries(assets)) {
    const name=path==='/'?'index.html':path==='/LICENSE'?'LICENSE.txt':path.slice(1)
    let bytes=Buffer.from(data,'base64')
    if(path==='/') bytes=bytes.toString().replace('<html lang="ru">','<html lang="ru" data-pages>').replace('href="./LICENSE"','href="./LICENSE.txt"')
    writeFileSync(out+'/'+name, bytes)
  }
  writeFileSync(out+'/release.json','null')
  writeFileSync(out+'/.nojekyll','')
}
