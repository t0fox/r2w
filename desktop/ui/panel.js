'use strict';
const $=id=>document.getElementById(id);
const invoke=(name,args)=>window.__TAURI__.core.invoke(name,args);
const put=(id,v)=>{const s=String(v);if($(id).textContent!==s)$(id).textContent=s};
let page='home',state,lock=false,toastTimer,rowsKey='';
function toast(s){put('toast',s);$('toast').hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('toast').hidden=true,4600)}
function theme(light){document.documentElement.classList.toggle('light',light);$('theme').lastElementChild.textContent=light?'Тёмная тема':'Светлая тема';localStorage.setItem('light',light?'1':'0')}
theme(localStorage.getItem('light')==='1');
$('theme').onclick=()=>theme(!document.documentElement.classList.contains('light'));
for(const button of document.querySelectorAll('nav button')){
 button.onclick=()=>{
  $(page).hidden=true;page=button.dataset.page;$(page).hidden=false;
  document.querySelector('nav [aria-current]').removeAttribute('aria-current');button.setAttribute('aria-current','page');
  document.querySelector('h1').textContent=button.childNodes[1].textContent.trim();
  document.querySelector('main').scrollTop=0;rowsKey='';if(state)render(state);request();
 }
}
function item(a,b,cls='entry'){
 const row=document.createElement('div');row.className=cls;
 for(const [text,tag] of [[a,cls==='row'?'span':'b'],[b,cls==='row'?'b':'span']]){
 const el=document.createElement(tag);el.textContent=text;row.append(el)}
 return row;
}
function entries(){
 const q=$('search').value.toLowerCase().trim(),s=state.service;
 const key=JSON.stringify([q,s.catalog]);if(rowsKey===key)return;rowsKey=key;
 const nodes=s.catalog.filter(({target:t})=>(t.host+t.endpoint).toLowerCase().includes(q)).map(({target:t,recipe,evidence,ms})=>
 item(t.host+'   ·   '+t.endpoint,[(t.transport===17?'QUIC':t.shape===7?'HTTP':'TLS'),recipe,evidence==='Application'?'Полный обмен':'Ответ протокола',ms+' мс',t.network===s.network?'Текущая сеть':'Другая сеть'].join('   ·   ')));
 $('entries').replaceChildren(...nodes);if(!nodes.length)put('entries',q?'Совпадений нет':'Здесь появятся подтверждённые решения.');
 $('clear').disabled=!s.catalog.length;
}
$('search').oninput=entries;
$('use_warp').onchange=()=>request($('use_warp').checked?'warp_on':'warp_off');
const ms=n=>n==null?'—':n+' мс';
function render(data){
 const s=data.service,m=s.stats;
 put('version','v'+data.version);put('count',s.catalog.length||'');
 if(data.connection&& !['ready','stopped'].includes(data.connection)){put('version','v'+data.version);put('service','Нет связи со службой');put('title','Статус недоступен');put('subtitle',data.connection==='denied'?'Нет доступа к службе R2W':'Не удалось получить данные');put('error',s.error);$('error').hidden=false;$('toggle').lastElementChild.textContent='Повторить';return}
 put('service',s.running?'Служба запущена':'Служба остановлена');$('service').classList.toggle('running',s.running);
 $('error').hidden=!s.error||(s.error==='Служба остановлена'&&!s.running);put('error',s.error);
 document.body.classList.toggle('on',s.enabled);
 put('title',s.enabled?(s.network?'Включено':'Ожидание сети'):s.desired?'Ошибка запуска':'Выключено');
 put('subtitle',s.enabled?(s.network?'R2W обрабатывает трафик компьютера':'Подбор продолжится после подключения'):'Трафик проходит без обработки R2W');
 $('toggle').lastElementChild.textContent=s.desired?'Выключить':'Включить';
 put('phase',!s.enabled?'Остановлен':m.active?'Проверяется потоков · '+m.active:'Ожидание подключений');
 put('applied',m.applied);put('cached','Из каталога · '+m.cached);
 put('protocol',m.protocol);put('application','Полный HTTP · '+m.application);put('last',ms(m.last_ms));
 put('times','Первый '+ms(m.cold_ms)+' / повтор '+ms(m.warm_ms));
 for(const [prefix,x,index] of [['svc',s,1],['ui',data,2]]){
  put(prefix+'CPU',x.memory?x.cpu.toFixed(1)+' %':'—');put(prefix+'Ram',x.memory?(x.memory/1048576).toFixed(1)+' МиБ':'—');$('meter'+index).value=x.cpu;
 }
 if(page==='catalog')entries();
 if(page==='logs'){
  $('details').replaceChildren(...[['TCP · получен SYN-ACK',m.connected],['TCP · подтверждено данных (ACK)',m.ack],['Протокол / полный HTTP',m.protocol+' / '+m.application],['Двусторонний RTP',m.voice],['DNS / Meta / заглушки',m.dns+' / '+m.meta+' / '+m.dns_blocked],['Тайм-ауты / ошибки возврата',m.timeouts+' / '+m.local_errors]].map(x=>item(...x,'row')));
  $('events').replaceChildren(...s.log.map(x=>item(new Date(Number(x.split(' ')[0])*1000).toLocaleTimeString('ru-RU'),x.slice(x.indexOf(' ')))));
  put('result',s.probe);$('probe').disabled=!s.enabled||s.probe==='Проверка…';$('export').disabled=!s.running;
 }
 if(page==='settings'){
  for(const key of ['updates','autostart'])$(key).checked=data[key];
  for(const key of ['dns','telegram']){$(key).checked=s[key];$(key).disabled=!s.running}
  put('telegram_status',s.telegram_status||(s.telegram?'Запустится вместе с обработкой':'Для Telegram Desktop · 127.0.0.1, порт 11443'));
  $('use_warp').checked=!!s.use_warp;$('use_warp').disabled=!s.running||(!s.use_warp&&!s.warp_available);
  put('warp',s.warp||'Нет данных');put('update',data.update||'Ежедневно при работающем интерфейсе');
  $('stop').disabled=!s.running;
 }
}
async function request(op='status'){
 if(lock){if(op!=='status')setTimeout(()=>request(op),100);return}
 lock=true;if(op!=='status')$('toggle').disabled=true;
 try{state=await invoke('control',{op});render(state)}catch(e){toast(e)}
 finally{lock=false;$('toggle').disabled=!state}
}
$('toggle').onclick=()=>request(state.connection&& !['ready','stopped'].includes(state.connection)?'status':state.service.desired?'disable':'enable');
for(const key of ['stop','probe'])$(key).onclick=()=>request(key);
for(const key of ['dns','telegram'])$(key).onchange=()=>request(key+($(key).checked?'_on':'_off'));
for(const key of ['autostart','updates'])$(key).onchange=async()=>{try{await invoke('preference',{name:key,on:$(key).checked})}catch(e){toast(e)}request()};
$('clear').onclick=()=>$('dialog').showModal();
$('dialog').onclose=()=>{if($('dialog').returnValue==='yes')request('clear');$('dialog').returnValue=''};
$('export').onclick=async()=>{try{toast('Сохранено в '+await invoke('export'))}catch(e){toast(e)}};
$('upgrade').onclick=async()=>{try{await invoke('upgrade');request()}catch(e){toast(e)}};
request();setInterval(()=>{if(!document.hidden)request()},1800);
