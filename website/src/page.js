const el = id => document.getElementById(id)
const dialog = document.querySelector('dialog')
function show(notes) {
  el('changes').hidden = !notes
  el('description').hidden = notes
  el('modal-title').textContent = notes ? 'Что нового' : 'R2W Desktop'
  dialog.showModal()
}
el('about').onclick = () => show(false)
el('release').onclick = () => show(true)
el('close').onclick = () => dialog.close()
dialog.onclick = e => { if (e.target === dialog) dialog.close() }
const pages = document.documentElement.hasAttribute('data-pages')
let loading = false
async function refresh(){
  if(loading || document.hidden) return
  loading = true
  try {
    const response = await fetch(pages ? './release.json' : '/api/release',{cache:'no-store',signal:AbortSignal.timeout(8000)})
    if(!response.ok) throw Error()
    const release = await response.json()
    const link = el('download')
    if(!release) {
      link.removeAttribute('href')
      link.setAttribute('aria-disabled','true')
      el('release').hidden=true
      el('source').removeAttribute('href')
      el('status').textContent = 'Готовим первый подписанный выпуск'
      link.querySelector('small').textContent = 'Скоро'
      return
    }
    if(!/^r2w-\d{8}-\d{4}-[a-f0-9]{7}-\d+(-\d+)?$/.test(release.release_id)) throw Error()
    const base = pages ? 'https://github.com/t0fox/r2w/releases/download/' : '/files/'
    const prefix = base + release.release_id + '/'
    const portable = pages && /^[a-f0-9]{64}$/.test(release.portable_sha256) && release.portable_size>0
    if (pages && !portable) throw Error()
    const size = portable ? release.portable_size : release.size
    el('status').textContent = 'v'+release.version+' · '+(size/1048576).toLocaleString('ru-RU',{maximumFractionDigits:1})+' МБ'
    el('date').textContent = 'v'+release.version+' · '+new Date(release.date).toLocaleDateString('ru-RU',{dateStyle:'long'})
    document.querySelector('code').textContent = portable ? release.portable_sha256 : release.sha256
    el('notes').textContent = release.notes.replace(/^### /gm,'').replace(/^- /gm,'• ')
    el('source').href = prefix+'r2w-source.tar.xz'
    document.querySelectorAll('.links a:not(#source)').forEach(a=>a.href=prefix+a.pathname.split('/').pop())
    link.href = prefix+(portable ? 'R2W.exe' : 'R2W-Desktop-x64.exe')
    link.removeAttribute('aria-disabled')
    link.querySelector('small').textContent = '.exe'
    el('release').hidden=false
  } catch {
    if(!el('download').href) {
      el('status').textContent = 'Не удалось проверить наличие выпуска'
      el('download').querySelector('small').textContent = 'Нет связи'
    }
  } finally { loading=false }
}
document.addEventListener('visibilitychange',refresh)
setInterval(refresh,180000)
refresh()
