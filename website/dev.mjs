// Только предпросмотр без доступа к публикации и записи данных выпуска.
import './build.mjs'
import worker from './dist/server/index.js'
import {createServer} from 'node:http'
import {Readable} from 'node:stream'
const i = process.argv.indexOf('--port')
createServer(async(req,res)=>{
  const reply=await worker.fetch(new Request('http://preview'+req.url,{method:req.method}),{BUCKET:{get:async()=>null}})
  res.writeHead(reply.status,Object.fromEntries(reply.headers))
  if(reply.body) Readable.fromWeb(reply.body).pipe(res)
  else res.end()
}).listen(Number(i>0 ? process.argv[i+1]:process.env.PORT || 5173),'0.0.0.0')
