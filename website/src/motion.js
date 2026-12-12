// Параметрическая восьмёрка с вращающимся сечением рисуется в порядке глубины.
(() => {
  const view = document.querySelector('canvas'), ctx = view.getContext('2d')
  const toggle = document.querySelector('#motion')
  if (!ctx) { toggle.hidden = true; return }
  document.querySelector('#still').hidden = true
  document.querySelector('#still').style.display = 'none'
  const {sin, cos, PI, exp} = Math, tau = PI * 2
  const reduced = matchMedia('(prefers-reduced-motion: reduce)')
  let moving = !reduced.matches
  try { moving &&= localStorage.motion !== 'off' } catch {}
  let width, height, zoom, gradient, seed = 41
  let time = 0, last = 0, id, x = 0, y = 0, ax = 0, ay = 0, enter = moving ? 0 : 1
  const random = () => (seed = seed * 16807 % 2147483647) / 2147483647
  const dust = Array.from({length: 1200}, () => [random()*1060-530,random()*470-235,random(),random()*tau])
  const sparks = Array.from({length: 3000}, () => [random()*tau,random()*tau,random(),random()**3,random(),random()-.5])
  const layers = 86, n = 185
  // Все нити используют общие касательную, нормаль, ширину и угол скручивания.
  const path = Array.from({length: n*2+1}, () => new Float32Array(7))
  const inks = ['#52dce7','#77f7ee','#d8f6e8','#ffbf83','#ff975c']
  const tint = x => inks[x < -155 ? 0 : x < -42 ? 1 : x < 42 ? 2 : x < 155 ? 3 : 4]
  function glow(x,y,r,colour) {
    const light = ctx.createRadialGradient(x,y,0,x,y,r)
    light.addColorStop(0,colour); light.addColorStop(1,'#00000000')
    ctx.fillStyle = light; ctx.fillRect(x-r,y-r,2*r,2*r)
  }
  function shape() {
    for(let i=0;i<path.length;i++){
      const t = i*PI/n - PI/2, u = sin(t), v = cos(t)
      const dx = 240*v, dy = 187*cos(2*t), len = Math.hypot(dx,dy)
      const point = path[i], pulse = sin(3*t-.86*time)
      point[0] = 241*u + 6*pulse + x*26*v
      point[1] = 192*u*v + 5*cos(3*t+.47*time) + y*26*v + x*15*u
      point[2] = -dy/len; point[3] = dx/len
      point[4] = 19+9*cos(4*t+time*.7)+7*sin(3*t-time*.82)
      point[5] = 3*t+time*.82+.6*pulse
      point[6] = v
    }
  }
  function ribbon(start, end, front) {
    ctx.strokeStyle = gradient
    for (let k=-3;k<layers;k++) {
      const f = k/layers, a = f*tau, wave = sin(5*a+.6*time)
      ctx.beginPath()
      for(let i=start;i<=end;i++){
        const [px,py,nx,ny,w,twist,d] = path[i]
        const off = k<0 ? 0 : (w*(.86+.15*wave)*cos(twist+a) + 6*sin(a*3+twist*1.6)+4*wave
          + (1-enter)*sin(9*a+twist)*145) * (k%9===1 ? 1.52:.90)
        const z = k<0 ? 0 : 10*sin(twist+a)
        ctx.lineTo(px+off*nx+z*x,py+off*ny+z*(y-.46))
      }
      ctx.lineWidth = k<0 ? [64,35,15][k+3] : k%13===0 ? 1.13 : .57
      ctx.globalAlpha = (k<0 ? .035 : k%13===0 ? .63 : .225+.095*cos(4*a+time)) * (front?1:.76) * enter
      ctx.stroke()
    }
  }
  function draw(){
    ctx.setTransform(1,0,0,1,0,0)
    ctx.clearRect(0,0,width,height)
    ctx.setTransform(zoom,0,0,zoom,width/2,height/2)
    ctx.globalCompositeOperation = 'lighter'
    ctx.globalAlpha = 1
    glow(-176,0,212,'#00566557');glow(176,0,212,'#7c411c4f')
    for(const [sx,sy,s,p] of dust) {
      ctx.globalAlpha = s*(.34+.23*sin(p+time)) * Math.max(0,1-(sy/219)**4)
      ctx.fillStyle = tint(sx)
      ctx.fillRect(sx+15*x*s+6*sin(time*.45+p),sy+11*y*s+7*cos(time*.4+p),s*1.6,s*1.6)
    }
    shape()
    ribbon(n,n*2,false)
    ctx.globalCompositeOperation='source-over';ctx.globalAlpha=.78
    glow(x*15,y*15,62,'#070d12')
    ctx.globalCompositeOperation='lighter'
    ribbon(0,n,true)
    for (const [t,p,s,r,rate,spread] of sparks) {
      const i = ((t+time*(.21+rate*.19))%tau)*n/PI, j = i|0
      const [px,py,nx,ny,w,twist] = path[j], next = path[j+1]
      const off = (w+8+r*86)*cos(twist+p) + 12*sin(p*3+twist*1.6) + (1-enter)*306*spread
      const dx=next[0]-px,dy=next[1]-py
      const a=px+nx*off+dx*(i-j), b=py+ny*off+dy*(i-j)
      ctx.globalAlpha=(.35+.6*s)*(.72+.28*sin(p+time*2))*(1-.65*r)
      ctx.fillStyle=tint(a)
      if(s>.98 && rate>.35){
        glow(a,b,6,a<0?'#62efff8f':'#ffc48996')
        ctx.fillStyle='#fffcf0';ctx.fillRect(a-1,b-1,2.1,2.1)
      } else if(s>.84) {
        ctx.strokeStyle=ctx.fillStyle;ctx.lineWidth=.85
        ctx.beginPath();ctx.moveTo(a,b);ctx.lineTo(a+dx*rate*1.6,b+dy*rate*1.6);ctx.stroke()
      } else ctx.fillRect(a,b,.65+s*1.22,.65+s*1.22)
    }
  }
  function size(){
    const rect=view.getBoundingClientRect(), scale=Math.min(devicePixelRatio,2,2250/rect.width)
    width=view.width=Math.round(rect.width*scale);height=view.height=Math.round(rect.height*scale)
    zoom=width/1060
    ctx.setTransform(zoom,0,0,zoom,width/2,height/2)
    gradient=ctx.createLinearGradient(-245,0,245,0)
    inks.forEach((c,i)=>gradient.addColorStop(i/4,c))
    draw()
  }
  function frame(now){
    if(now-last>1000/46){
      const dt=Math.min(.06,(now-last)/1000);last=now
      time+=dt; enter=1-(1-enter)*exp(-4.6*dt)
      x+=(ax-x)*(1-exp(-4*dt));y+=(ay-y)*(1-exp(-4*dt))
      draw()
    }
    id=requestAnimationFrame(frame)
  }
  function play(){
    cancelAnimationFrame(id)
    toggle.setAttribute('aria-pressed',String(moving))
    if(moving&&!document.hidden&&!document.querySelector('dialog').open) id=requestAnimationFrame(frame)
    else if(enter<.99){enter=1;draw()}
  }
  toggle.onclick=()=>{ moving=!moving;try{localStorage.motion=moving?'on':'off'}catch{}play() }
  reduced.onchange=()=>{ if(reduced.matches){moving=false;play()} }
  window.addEventListener('pointermove',e=>{ax=2*e.clientX/innerWidth-1;ay=2*e.clientY/innerHeight-1},{passive:true})
  document.documentElement.addEventListener('pointerleave',()=>{ax=ay=0})
  document.addEventListener('visibilitychange',play)
  new MutationObserver(play).observe(document.querySelector('dialog'),{attributes:true,attributeFilter:['open']})
  new ResizeObserver(size).observe(view)
  size();play()
})()
