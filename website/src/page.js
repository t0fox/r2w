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
function unavailable(message, badge) {
  const link = el('download')
  link.removeAttribute('href')
  link.setAttribute('aria-disabled','true')
  link.querySelector('small').textContent = badge
  el('release').hidden = el('mirror').hidden = true
  for (const id of ['mirror','source','manifest','proof']) el(id).removeAttribute('href')
  el('status').textContent = message
  if (dialog.open && !el('changes').hidden) dialog.close()
}
function applyRelease(release) {
  if (release === null) return unavailable('Готовим первый подписанный выпуск','Скоро')
  const tag = release?.release_id
  const preview = pages && release?.channel === 'preview'
  const version = release?.version
  const validTag = preview
    ? /^v\d+\.\d+\.\d+-preview\.\d+$/.test(tag) && tag.startsWith('v'+version+'-')
    : /^r2w-\d{8}-\d{4}-[a-f0-9]{7}-\d+(-\d+)?$/.test(tag)
  const size = pages ? release?.portable_size : release?.size
  const digest = pages ? release?.portable_sha256 : release?.sha256
  const date = new Date(release?.date)
  if (!validTag || typeof tag !== 'string' || typeof version !== 'string' ||
      !/^\d+\.\d+\.\d+$/.test(version) || typeof digest !== 'string' || !/^[a-f0-9]{64}$/.test(digest) ||
      !Number.isSafeInteger(size) || size <= 0 || !Number.isFinite(date.getTime()) || typeof release?.notes !== 'string')
    return unavailable('Не удалось проверить данные выпуска','Недоступно')
  const github = 'https://github.com/t0fox/r2w/releases/download/'+tag+'/'
  const prefix = preview ? './downloads/'+tag+'/' : pages ? github : '/files/'+tag+'/'
  const link = el('download')
  el('status').textContent = (preview ? 'Тестовая ' : 'v')+version+' · '+(size/1048576).toLocaleString('ru-RU',{maximumFractionDigits:1})+' МБ'
  el('date').textContent = 'v'+version+' · '+date.toLocaleDateString('ru-RU',{dateStyle:'long'})
  document.querySelector('code').textContent = digest
  el('notes').textContent = release.notes.replace(/^### /gm,'').replace(/^- /gm,'• ')
  el('source').href = prefix+'r2w-source.tar.xz'
  el('manifest').href = prefix+(preview ? 'SHA256SUMS' : 'r2w.json')
  el('manifest').textContent = preview ? 'SHA-256' : 'Манифест'
  el('proof').href = prefix+(preview ? 'R2W.sigstore.json' : 'r2w.json.sig')
  el('proof').textContent = preview ? 'Подпись Sigstore' : 'Подпись'
  el('mirror').hidden = !preview
  if (preview) el('mirror').href = github+'R2W.exe'
  link.href = prefix+(pages ? 'R2W.exe' : 'R2W-Desktop-x64.exe')
  link.removeAttribute('aria-disabled')
  link.querySelector('small').textContent = '.exe'
  el('release').hidden = false
}
async function refresh(){
  if(loading || document.hidden) return
  loading = true
  try {
    const response = await fetch(pages ? './release.json' : '/api/release',{cache:'no-store',signal:AbortSignal.timeout(8000)})
    if(!response.ok) throw Error()
    applyRelease(await response.json())
  } catch {
    // При недоступном JSON остаётся проверенная ссылка из статического HTML.
    if(!el('download').href) unavailable('Не удалось проверить наличие выпуска','Нет связи')
  } finally { loading=false }
}
document.addEventListener('visibilitychange',refresh)
setInterval(refresh,180000)
refresh()
