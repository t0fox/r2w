"""Проверка панели Tauri в Chromium на воспроизводимых данных IPC."""
import os
from pathlib import Path
from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parents[1]
output = Path(os.environ.get("PANEL_CAPTURE", root / "build" / "panel"))
output.mkdir(parents=True, exist_ok=True)
mock = r"""
window.test = {enabled:false,connection:'ready',actions:[],meta:true,telegram:true};
const sample = [
  ['www.example.org','192.0.2.14:443','Middle',6,1,118],
  ['video.example.org','192.0.2.28:443','Reverse',6,1,52],
  ['static.example.net','[2001:db8::2]:443','QuicSplit',17,3,68],
  ['test.example.net','192.0.2.5:80','Direct',6,7,47]
];
const plans=['Direct','Header','Middle','Reverse','QuicSplit'].map(name=>({name,body:({Middle:"tcp tls\nsplit sni_middle +0\norder forward",Reverse:"tcp tls\nsplit sni_start +1\norder reverse",QuicSplit:"udp quic\nquicsplit 1"})[name]||name}));
const boxes={'W-283a12bd738348ea':{Middle:[0],Reverse:[1]},'W-66c35d918b3613ec':{QuicSplit:[2]},'W-c940f33fa28325fc':{Direct:[3]}};
const catalog=sample.map(([host,endpoint,recipe,transport,shape,ms],i)=>({
 target:{host,endpoint,transport,shape,network:i===3?'wifi':'ethernet',profile:1,backend:1,interface:7},ms,recipe,at:Math.floor(Date.now()/1000)-i*13,evidence:i===3?'Application':'Protocol'
}));
const samples=catalog.map((r,i)=>({...r,...r.target,id:i+1,attempt:1,acked:i===0,stage:['ACK','protocol','timeout','application'][i]}));
window.__TAURI__={core:{invoke:async(key,args)=>{
 const op=args?.op;
 if(key==='control')test.lastControl=args;
 const brief=op==="overview"||op==="monitor"; if(!brief&&op!=='status')test.actions.push(op||key);
 if(op==='enable')test.enabled=true;
 if(op==='disable')test.enabled=false;
 if(op==='stop'){test.enabled=false;test.connection='stopped'}
 if(op==='clear')test.empty=true;
 if(op==='telegram_check')test.checked=true;
 if(op?.telegram_cf!==undefined)test.cf=op.telegram_cf;
 for(const k of ['meta','telegram'])if(op===k+'_on'||op===k+'_off')test[k]=op===k+'_on';
 if(op?.meta_product)test.disabled=1<<op.meta_product[0];
 if(key==='export')return 'report.json';
 if(key==='preference'){test[args.name]=args.on;return args.on}
 const portable=location.search==='?portable';
 const running=test.connection==='ready',enabled=running&&test.enabled,filled=enabled&&!test.empty;
 const stats={packets:4823,applied:86,cached:34,active:1,connected:112,ack:95,protocol:73,application:14,last_ms:52,cold_ms:118,warm_ms:52,meta:6,voice:2,rtc_hello:3,rtc_reply:3,rtc_stage:2,rtc_port:2053,voice_requests:3,voice_replies:2,voice_stage:test.voiceStage??3,voice_stun:2,voice_timeouts:1,voice_in:218,voice_out:133,voice_ms:42,meta_repaired:2,local_errors:0,timeouts:3};
 if(enabled)stats.client_tls={applied_only:7,recheck:3,transport_ack:8,encrypted_record:1,explicit_peer_alert:2,server_hello:43,suppressed_preferences:3,recovered:1,last:'later-server-hello'};
 if(!enabled)for(const k in stats)stats[k]=k.endsWith('_ms')?null:0;
 return {portable,version:'0.1.0',memory:30100000,cpu:.3,updates:test.updates??true,autostart:test.autostart,minimize:test.minimize??true,connection:test.connection,
 resources:{system:88.1,svc:portable&&!enabled?null:.2,gui:.3,web:{counted:5,memory:96300000,cpu:1.2,count:5,read:5}},catalog:brief?null:{boxes:filled?boxes:{},plans,domains:['example.org','example.org','example.net','example.net']},
 service:{enabled,running:portable?enabled:running,desired:enabled,version:'0.1.0',network:'ethernet',network_epoch:test.epoch||'1',stats:running?stats:{},capacity:2048,
 experience:!brief&&filled?catalog.map(r=>({...r,average_ms:r.ms,successes:4,rejected_at:0})):[],
 dc_checks:test.checked?Array.from({length:10},(_,i)=>({dc:Math.floor(i/2)+1,media:!!(i%2),stage:i===3?'timeout':'ok',ms:65+i})):[],
 catalog_revision:"1",catalog:!brief&&filled?catalog:[],outcomes:filled?samples.slice(1):[],activity:filled?samples.slice(0,1):[],
 log:['1773999890  Обработка отключена'],memory:portable&&!enabled?0:18700000,cpu:.2,meta_enabled:test.meta,meta_disabled:test.disabled||0,protection:Array.from({length:7},(_,i)=>({seen:1,verified:i===4?0:1,failed:0,checking:i===4,http_replies:i===0?1:0,http_errors:i===0?1:0})),telegram:test.telegram,telegram_cf:!!test.cf,telegram_activity:{active:test.active||0,confirmed:test.confirmed||0},
 telegram_status:enabled&&test.telegram?'SOCKS5 · 127.0.0.1:11443':'',
 error:test.connection==='denied'?'Отказано в доступе. (os error 5)':''}};
}}};
"""
errors = []
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.getenv("PANEL_BROWSER"))
    page = browser.new_page(viewport={"width":1080,"height":720})
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: print("console",m.text[:135]) if m.type=="error" else None)
    page.add_init_script(mock)
    page.set_default_timeout(2800)
    ui = root / "desktop/ui"
    def serve(route):
        path = (ui / route.request.url.split(".invalid/")[1].split("?")[0]).resolve()
        if path.is_relative_to(ui) and path.is_file():
            route.fulfill(path=path)
        else:
            route.abort()
    page.route("https://panel.invalid/**", serve)
    page.goto("https://panel.invalid/index.html")
    assert page.evaluate("new Set([...document.querySelectorAll('[id]')].map(n=>n.id)).size===document.querySelectorAll('[id]').length")
    page.wait_for_timeout(810)
    def snap(name):
        page.screenshot(path=output / f"{name}.png")
    def click(css):
        page.locator(css).first.click()
    def go(name):
        click('[data-nav="'+name+'"]')
    print("screens",page.locator(".sheet").evaluate_all("ns=>ns.map(n=>[n.id,n.parentNode.id])"),errors)
    snap("off")
    click("#toggle")
    page.wait_for_timeout(950)
    snap("active")
    print("errors",errors)
    assert page.inner_text("#now-title")=="Обработка включена"
    assert page.inner_text("#discovery-cpu-value")=="1.7 %"
    assert '1.7%' in page.get_attribute("#cpu-plot","aria-valuetext")
    click('#cpu-ranges [data-seconds="300"]')
    assert "−5 мин" in page.inner_text(".cpu-axis")
    page.focus("#cpu-plot")
    page.keyboard.press("Home")
    assert page.get_attribute("#cpu-plot","aria-valuenow")=="0"
    click('#cpu-ranges [data-seconds="60"]')
    assert page.evaluate("""async () => {
      const row=document.querySelector('#searches .live-item');
      const original=registry;
      for(let i=0;i<80;i++){
        const d=await window.__TAURI__.core.invoke('control',{op:'overview'});
        d.service.stats.active=i%2;
        d.service.activity[0]={...d.service.activity[0],host:'test'+i+'.invalid'};
        d.service.stats.last_ms=i;
        render(d);
      }
      return original===registry && row===document.querySelector('#searches .live-item') &&
        document.querySelector('#now-title').textContent==='Обработка включена' &&
        document.querySelector('#shortcuts a:last-child b').textContent==='4';
    }""")
    page.evaluate("request()")
    click("#workload-meta")
    assert page.locator("#active-flows .flow-detail").count()==1
    click("#active-flows summary")
    click("#freeze")
    page.wait_for_timeout(450)
    snap("searches")
    assert page.evaluate("""async () => {
      const current = document.querySelector('#active-flows .flow-detail');
      const original = window.sampleR2wCpu;
      let samples = 0;
      window.sampleR2wCpu = () => samples++;
      await poll();
      window.sampleR2wCpu = original;
      return !samples && test.lastControl.op === 'overview' && !test.lastControl.sample &&
        current === document.querySelector('#active-flows .flow-detail');
    }""")
    page.evaluate("test.epoch='2'; poll()")
    page.wait_for_function("document.getElementById('freeze').getAttribute('aria-pressed')==='false'")
    go("now")
    click("#shortcuts a[href='#boxes-list-title']")
    page.wait_for_timeout(600)
    assert page.locator("#rank-list .learn-item").count()==4
    assert page.inner_text("#catalog-family-count")=="2"
    assert page.locator("#boxes-body>.box-card").count()==3
    click("#boxes-body summary")
    page.wait_for_timeout(350)
    assert page.locator("#boxes-body .box-body .plan").count()==2
    click("#boxes-body .plan summary")
    page.wait_for_timeout(410)
    page.evaluate("document.querySelector('#boxes-body .box-card').scrollIntoView({block:'start'})")
    page.wait_for_timeout(450)
    snap("box")
    assert page.locator('#boxes-body .bindings tbody tr').count()==2
    assert page.locator('#boxes-body .plan[open] .plan-explanation').count()==1
    assert page.evaluate("""async () => {
      const plan=document.querySelector('#boxes-body .plan[open]');
      const data=await window.__TAURI__.core.invoke('control',{op:'overview'});
      data.service.catalog_revision='2';
      render(data);
      return document.querySelector('#boxes-body .plan[open]')===plan && document.querySelector('#reload-catalog').textContent.includes('•');
    }""")
    page.evaluate("document.querySelector('#recipes-heading').scrollIntoView({block:'start'})")
    page.wait_for_timeout(500)
    snap('plans')
    click("#experience-panel-plans .experience-plan-link")
    page.wait_for_timeout(520)
    assert page.locator('#boxes-body .plan[open] summary:focus').count()==1
    click("#experience-tab-bindings")
    assert page.locator("#experience-panel-bindings tbody tr").count()==4
    page.select_option("#scope","here")
    assert page.locator("#experience-panel-bindings tbody tr").count()==3
    page.fill("#filter","video")
    assert page.locator("#experience-panel-bindings tbody tr").count()==1
    click("#filter-clear")
    page.keyboard.press("Control+k")
    page.fill("#command-input","static.example")
    page.keyboard.press("Enter")
    assert page.input_value("#filter")=="static.example.net"
    click("#clear")
    page.keyboard.press("Escape")
    assert "clear" not in page.evaluate("test.actions")
    for width,height in [(1080,720),(915,618),(720,520)]:
        page.set_viewport_size(dict(width=width,height=height))
        for name in ['live','telegram','voice','protector','updates','diagnostics','logs','settings','boxes','now']:
            go(name)
            page.wait_for_timeout(670 if width==1080 else 240)
            if width==1080 or name=="now":snap(f"{name}-{width}")
            over=page.evaluate("""[...document.querySelectorAll('.sheet:not([hidden]),.sheet:not([hidden]) *, .mast, .rail')].filter(n=>n.clientWidth>1 && n.scrollWidth>n.clientWidth+4 && !n.closest('svg') && !n.matches('input,canvas,select,.wave,.decode-ink,.visually-hidden')).slice(0,7).map(n=>[n.id||n.className||n.tagName,n.scrollWidth-n.clientWidth])""")
            if over:errors.append(("overflow",width,name,over))
            assert page.locator('.sheet:visible').count()==1
    # Воспроизводим заявленную нагрузку. Опрос должен сохранять деревья результатов.
    page.evaluate("""async () => {
        const d=await window.__TAURI__.core.invoke('control',{op:'status'});
        d.service.catalog=Array.from({length:306},(_,i)=>({...d.service.catalog[0],target:{...d.service.catalog[0].target,host:'host'+i+'.example.org'}}));
        d.catalog.boxes={};
        d.service.catalog.forEach((r,i)=>{
          const box=d.catalog.boxes['W-'+String(i%27).padStart(16,'0')]??={Middle:[]};
          box.Middle.push(i);
        });
        d.service.catalog_revision='batch';
        render(d);
        if(registry.length!==306) throw Error('missing bindings');
        const hero=document.querySelector('#now-title'), card=document.querySelector('#searches .live-item');
        const mutations=new MutationObserver(()=>{});
        for (const id of ['memory-components','memory-stack','discovery-slots','overview-services'])
          mutations.observe(document.getElementById(id), {subtree:true,attributes:true,childList:true});
        render(structuredClone(d));
        if(mutations.takeRecords().length)throw Error('stable snapshot changed dashboard');
        mutations.disconnect();
        const original=registry;
        const baseline=document.getElementsByTagName('*').length;
        for(let i=0;i<100;i++){
          const snapshot=await window.__TAURI__.core.invoke('control',{op:'overview'});
          snapshot.service.stats.active=i%9;
          snapshot.service.stats.last_ms=i;
          snapshot.service.activity[0]={...snapshot.service.activity[0],id:i,host:'load'+i+'.invalid'};
          render(snapshot);
        }
        if(original!==registry||hero!==document.querySelector('#now-title')||card!==document.querySelector('#searches .live-item')||baseline!==document.getElementsByTagName('*').length)throw Error('poll rebuilt dashboard');
        await request();
    }""")
    print('306 bindings, 100 ticks, stable overview')
    click("#theme")
    page.wait_for_timeout(510)
    snap("light")
    go("settings")
    click("#autostart")
    assert page.is_checked("#minimize")
    click("#minimize")
    assert not page.evaluate('test.minimize')
    go("diagnostics")
    click("#client-tls summary")
    page.wait_for_function("document.getElementById('tls-reason').textContent.includes('Поздний ServerHello')")
    assert '3 / 1' in page.inner_text('#tls-outcomes')
    assert '43' in page.inner_text('#tls-outcomes')
    click("#client-tls summary")
    assert page.evaluate("""() => {
      const now = Date.now();
      document.getElementById('range').value = '24';
      historyRows = Array.from({length: 5760}, (_,i) => [now - (5759-i)*15000, 1048576*(i+1), i%100]);
      graph();
      const svg = document.querySelector('#chart svg'), path = svg.querySelector('path');
      const cursor = document.getElementById('cursor');
      const old = document.getElementById('caption').textContent;
      const observer = new MutationObserver(()=>{});
      observer.observe(svg, {childList:true, attributes:true, subtree:true});
      for(let i=0;i<100;i++) graph();
      const stable = observer.takeRecords().length === 0;
      cursor.value = 0;
      cursor.dispatchEvent(new Event('input'));
      const ok = cursor.max === "5759" && stable && path === document.querySelector('#chart path') &&
        old !== document.getElementById('caption').textContent;
      observer.disconnect();
      historyRows = [];
      pin = null;
      graph();
      return ok && !document.querySelector('#chart svg');
    }""")
    print("5760 samples, 100 ticks, stable history graph")
    click("#collect")
    click("#refresh")
    click("#export")
    go("telegram")
    assert "нет подтверждённых" in page.inner_text("#telegram-status")
    click("#telegram-cf")
    assert page.evaluate('test.cf')
    page.evaluate("test.active=1;test.confirmed=1;request()")
    assert "получен ответ" in page.inner_text("#telegram-status")
    page.evaluate("test.active=0;test.confirmed=0;request()")
    assert "нет подтверждённых" in page.inner_text("#telegram-status")
    click("#dc-check")
    assert page.locator("#dc-results tr").count()==5
    assert "Тайм-аут" in page.inner_text("#dc-results")
    assert "9 из 10" in page.inner_text("#telegram-details")
    page.locator('#dc-results').scroll_into_view_if_needed()
    page.wait_for_timeout(550)
    snap("telegram-results")
    click("#telegram-on")
    go("voice")
    assert "Обмен RTP" in page.inner_text("#voice-state")
    for stage, label in [(5, 'RTP не подтверждён'), (6, 'Нет активности')]:
        page.evaluate(f"test.voiceStage={stage};request()")
        page.wait_for_function("label=>document.querySelector('#voice-state').textContent===label",arg=label)
        assert "две минуты" in page.inner_text("#voice-guide")
    go("protector")
    assert "HTTP 4xx и 5xx" in page.inner_text('#meta-details')
    click("#product-1")
    assert not page.is_checked("#product-1")
    click("#meta-on")
    go("boxes")
    click("#clear")
    click("#yes")
    go("now")
    click("#toggle")
    page.evaluate("test.connection='denied';request()")
    page.wait_for_timeout(700)
    snap("denied")
    assert 'Нет связи' in page.inner_text("#now-title")
    assert page.inner_text("#metric-packets")=="—"
    assert page.inner_text("#toggle")=="Повторить"
    assert set(['export','clear','enable','disable','preference','telegram_off','meta_off']).issubset(page.evaluate('test.actions.filter(x=>typeof x==="string")'))
    print("actions",page.evaluate('test.actions'),"errors",errors)
    assert not errors
    page.set_viewport_size(dict(width=1080,height=720))
    page.goto("https://panel.invalid/index.html?portable")
    page.wait_for_timeout(830)
    assert page.inner_text('#now-title')=='Готово к запуску'
    assert page.inner_text('.mast-state-text')=='Без установки'
    assert page.inner_text('#discovery-cpu-value')=='1.5 %'
    snap('portable')
    click('#toggle')
    page.wait_for_timeout(750)
    assert page.inner_text('#now-title')=='Обработка включена'
    snap('portable-active')
    go('settings')
    assert not page.locator('#autostart').is_visible()
    assert 'выйти' in page.inner_text('#stop')
    go('updates')
    assert not page.locator('#update-auto').is_visible()
    assert page.inner_text('#update-check')=='Копировать ссылку'
    go('now')
    click('#toggle')
    page.wait_for_timeout(480)
    assert page.inner_text('#now-title')=='Готово к запуску'
    print('portable labels, activation, shutdown and update view',errors)
    assert not errors
    browser.close()
