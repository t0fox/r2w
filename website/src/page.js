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
let loading = false
async function refresh(){
  if(loading || document.hidden) return
  loading = true
  try {
    const response = await fetch('/api/release',{cache:'no-store',signal:AbortSignal.timeout(8000)})
    if(!response.ok) throw Error()
    const release = await response.json()
    const link = el('download')
    if(!release) {
      el('status').textContent = 'Готовим первый подписанный выпуск'
      link.querySelector('small').textContent = 'Скоро'
      return
    }
    const prefix = '/files/'+release.release_id+'/'
    el('status').textContent = 'v'+release.version+' · '+(release.size/1048576).toLocaleString('ru-RU',{maximumFractionDigits:1})+' МБ'
    el('date').textContent = 'v'+release.version+' · '+new Date(release.date).toLocaleDateString('ru-RU',{dateStyle:'long'})
    document.querySelector('code').textContent = release.sha256
    el('notes').textContent = release.notes.replace(/^### /gm,'').replace(/^- /gm,'• ')
    el('source').href = prefix+'r2w-source.tar.xz'
    document.querySelectorAll('.links a:not(#source)').forEach(a=>a.href=prefix+a.pathname.split('/').pop())
    link.href = prefix+'R2W-Desktop-x64.exe'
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
