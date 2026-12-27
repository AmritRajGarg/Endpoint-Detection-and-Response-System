import { $, esc, icon, number, clock, dateTime, tag, levels, navigateButton, loading, blank } from './common.js'

// The decorative contours are intentionally separate from the measured chart.
function landscape(){
  const lines=Array.from({length:40},(_,i)=>{
    const t=i/39
    return `<path d="M0 ${187+82*t} C110 ${188-240*t} 188 ${43+284*t} 345 ${118+90*t}
       S524 ${-38+420*t} 668 ${138-45*t} S852 ${64+287*t} 991 ${53+134*t} S1162 ${10+238*t} 1260 ${20+203*t}"/>`
  }).join('')
  return `<svg class="terrain" aria-hidden="true" viewBox="0 0 1200 230" preserveAspectRatio="none">
    <defs><linearGradient id="contours">
      <stop stop-color="currentColor" stop-opacity="0"/><stop offset=".48" stop-color="currentColor" stop-opacity=".75"/>
      <stop offset="1" stop-color="currentColor" stop-opacity=".45"/></linearGradient></defs>
    <g stroke="url(#contours)" fill="none" stroke-width="1.1">${lines}</g></svg>`
}
function dial(){
  const ticks=Array.from({length:51},(_,i)=>
    `<path d="M100 9v${i%5===0?13:8}" transform="rotate(${-140+i*5.6} 100 100)" />`).join('')
  return `<button id="riskInfo" aria-label="How endpoint risk is calculated">
    <svg viewBox="0 0 200 200" aria-hidden="true">
      <g class="ticks">${ticks}</g>
      <circle r="73" cx="100" cy="100" pathLength="360" transform="rotate(130 100 100)" stroke-dasharray="280 360"/>
      <circle id="arc" r="73" cx="100" cy="100" pathLength="360" transform="rotate(130 100 100)" stroke-dasharray="0 360"/>
    </svg>
    <span id="risk">—</span>
    <span class="dialLabel">Endpoint risk ${icon('info',13)}</span>
  </button>`
}
function stat(id,label,view,symbol,details){
  return `<button class="stat" title="${details}" data-go="${view}">
    <span>${icon(symbol,15)}${label}</span><strong id="${id}">—</strong>
    </button>`
}
export function initOverview(span, changeSpan, openAlert, filter, inspectTime){
  $('#overview').innerHTML=`
    <section class="horizon">
      ${landscape()}
      <div class="summary">
        <div class="eyebrow">${icon('audit',15)} Last 24 hours</div>
        <h2 id="summaryTitle">Reading activity…</h2>
        <div id="summaryActions" class="row"><button id="explore" class="primary" data-go="events">View activity ${icon('arrow',16)}</button></div>
      </div>
      ${dial()}
    </section>
    <div class="split">
      <section class="panel plot">
        <div class="paneltop row between">
          <h2>Event activity</h2>
          <div class="group" id="range">
            ${[60,300,3600].map((v,i)=>`<button data-span="${v}" aria-pressed="${v===span}">${['1 min','5 min','1 hr'][i]}</button>`).join('')}
          </div>
        </div>
        <div class="figures">
          ${stat('rate','Events / sec','events','events','10-second average · open live monitoring')}
          ${stat('running','Processes','processes','processes','Open the process tree')}
          ${stat('sockets','Connections','network','network','Inspect TCP and UDP sockets')}
        </div>
        <div class="timeline">
          <button id="chart" disabled aria-label="Event timeline. Use left and right arrows to select an interval and Enter to open its events.">${loading}</button>
          <output hidden id="tip"></output>
        </div>
        <div class="row between chartfoot"><small id="legend"></small><button class="plain" id="peak" disabled>Inspect peak ${icon('arrow',15)}</button></div>
      </section>
      <section class="panel inbox">
        <div class="paneltop row between">
          <h2>Recent alerts</h2>
          <div class="group" id="which"><button aria-pressed="true">All</button><button aria-pressed="false">Critical</button></div>
        </div>
        <div id="distribution">${loading}</div>
        <div id="recent">${loading}</div>
        <div class="footer row between"><small>Last 24 hours</small>${navigateButton('alerts','View all alerts')}</div>
      </section>
    </div>
    <section class="panel resources">
      <h2>System resources</h2><div id="meters"></div>
    </section>`
  $('#summaryActions').append($('#badge'))
  const hero=$('.horizon')
  if(!matchMedia('(prefers-reduced-motion: reduce)').matches){
    hero.onpointermove=e=>{
      const rect=hero.getBoundingClientRect()
      hero.style.setProperty('--shift',((e.clientX-rect.left)/rect.width-.5)*24+'px')
    }
    hero.onpointerleave=()=>hero.style.removeProperty('--shift')
  }
  let current, critical=false, cursor=null
  const chart=$('#chart'), tip=$('#tip')
  function select(group,button){
    for(const b of group.children)b.setAttribute('aria-pressed',String(b===button))
  }
  $('#range').onclick=e=>{
    if(!e.target.dataset.span)return
    select(e.currentTarget,e.target)
    cursor=null
    chart.disabled=true
    tip.hidden=true
    chart.innerHTML=loading
    $('#legend').textContent=''
    $('#peak').disabled=true
    changeSpan(Number(e.target.dataset.span))
  }
  $('#which').onclick=e=>{
    if(e.target.tagName!=='BUTTON')return
    select(e.currentTarget,e.target)
    critical=e.target===e.currentTarget.lastElementChild
    if(current)recent()
  }
  function recent(){
    const rows=critical?current.critical:current.latest
    const list=$('#recent')
    const key=(critical?'c':'a')+rows.map(r=>r.id).join(',')
    if(list.dataset.rows===key)return
    list.dataset.rows=key
    list.innerHTML=rows.map(r=>`<button class="alertline">
      ${tag(r.severity)}<b>${esc(r.title)}</b><time>${clock(r.ts)}</time><small>${esc(r.technique)}</small>
      ${icon('right',15)}</button>`).join('')||
      `<div class="quiet">${icon('alerts',21)}<strong>${critical?'No critical alerts':'No rule alerts'}</strong>
        <span>${critical?'Choose All to review other severities.':'New rule matches will appear here.'}</span></div>`
    Array.from(list.querySelectorAll('button')).forEach((b,i)=>b.onclick=()=>openAlert(rows[i]))
  }
  $('#riskInfo').onclick=()=>{
    if(!current)return
    $('#investigate').hidden=true
    $('#drawer h2').textContent='Endpoint risk · 24 hours'
    $('#quick').replaceChildren()
    $('#drawer dl').innerHTML=`<dt>Score</dt><dd>${current.risk} / 100 · ${current.signals} distinct signals</dd>
      <dt>Highest severity</dt><dd>Low 5 · Medium 25 · High 55 · Critical 85</dd>
      <dt>Additional signals</dt><dd>Add 5 for each additional distinct rule, up to 15. Repeated hits on a rule count once.</dd>
      <dt>Defender</dt><dd>${current.defender} native detections. Any number counts as one critical signal. The severity chart counts rule alerts only.</dd>
      <dt>Coverage</dt><dd>This score reflects observed activity. Check sensor access and event loss before interpreting a low score.</dd>`
    $('#drawer').showModal()
  }

  function indexAt(x){
    const rect=$('#chart svg').getBoundingClientRect()
    return Math.min(59,Math.max(0,Math.floor(((x-rect.left)/rect.width*640-44)/9.8)))
  }
  function peak(){
    return current.series.lastIndexOf(Math.max(...current.series))
  }
  function showPoint(i){
    cursor=i
    tip.hidden=i===null
    const marker=$('#marker')
    if(!current||!marker)return
    marker.style.display=i===null?'none':''
    if(i===null)return
    const x=44+(i+.5)*9.8
    marker.setAttribute('x',x-4.9)
    tip.style.left=Math.min(73,Math.max(27,x/640*100))+'%'
    tip.textContent=clock(current.end-(60-i)*current.step)+' · '+number(current.series[i])+' events'
  }
  function openPoint(i){
    if(!current)return
    const start=current.end-(60-i)*current.step
    // History accepts an inclusive upper bound, chart bins exclude it.
    inspectTime(start,start+current.step-.000001)
  }
  chart.onpointermove=e=>{if(current&&!chart.disabled)showPoint(indexAt(e.clientX))}
  chart.onpointerleave=chart.onblur=()=>showPoint(null)
  chart.onkeydown=e=>{
    if(!current)return
    if(e.key==='Escape')showPoint(null)
    if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key))return
    e.preventDefault()
    const next=e.key==='Home'?0:e.key==='End'?59:(cursor??peak())+(e.key==='ArrowLeft'?-1:1)
    showPoint(Math.min(59,Math.max(0,next)))
  }
  chart.onclick=e=>{if(current)openPoint(e.detail?indexAt(e.clientX):(cursor??peak()))}
  $('#peak').onclick=()=>{if(current)openPoint(peak())}
  $('#peak').onpointerenter=()=>{if(current)showPoint(peak())}
  $('#peak').onpointerleave=()=>showPoint(null)
  $('#distribution').innerHTML=levels.map(l=>`<button class="${l}" data-level="${l}">
    <span>${l}</span><b>—</b></button>`).join('')
  $('#distribution').querySelectorAll('button').forEach(b=>b.onclick=()=>filter(b.dataset.level))

  return s=>{
    current=s
    chart.disabled=false
    const total=levels.reduce((sum,l)=>sum+s.severity[l],0)
    const tone=s.risk>=85?'critical':s.risk>=55?'high':s.risk>=25?'medium':s.risk?'low':'accent'
    $('#riskInfo').style.setProperty('--tone','var(--'+tone+')')
    $('#arc').setAttribute('stroke-dasharray',s.risk*2.8+' 360')
    $('#risk').innerHTML=number(s.risk)+'<em>/100</em>'
    $('#summaryTitle').textContent=s.defender?'Defender detected a threat':total?
      number(total)+(total===1?' rule alert':' rule alerts'):'No alerts recorded'
    const explore=$('#explore')
    const target=s.defender?'defender':total?'alerts':'events'
    if(explore.dataset.target!==target){
      explore.dataset.target=target
      explore.dataset.go=total&&!s.defender?'alerts':'events'
      explore.innerHTML=(s.defender?'View Defender events':total?'Review alerts':'View live activity')+icon('arrow',16)
    }
    $('#rate').textContent=s.rate.toFixed(1)
    const sum=s.series.reduce((a,b)=>a+b,0)
    $('#legend').textContent=number(sum)+' events · '+s.step+'s intervals'
    $('#peak').disabled=!sum
    chart.innerHTML=plot(s)
    showPoint($('#peak').matches(':hover')?peak():cursor)
    for(const l of levels)$('#distribution [data-level="'+l+'"] b').textContent=number(s.severity[l])
    recent()
  }
}

function plot(s){
  const max=Math.max(...s.series)
  const unit=10**Math.floor(Math.log10(Math.max(4,max)/4))
  const ceiling=Math.ceil(Math.max(4,max)/4/unit)*unit*4
  const axis=[0,1,2,3,4].map(i=>{
    const y=158-i*36
    const time=clock(s.end-s.step*(60-15*i))
    return `<path d="M44 ${y}H632" stroke="var(--line)" stroke-dasharray="3 4"/>
      <text x="34" y="${y+4}" text-anchor="end">${number(ceiling*i/4)}</text>
      <text x="${44+i*147}" y="184" class="tick${i}" text-anchor="${i===0?'start':i===4?'end':'middle'}">${time}</text>`
  }).join('')
  const bars=s.series.map((v,i)=>{
    const h=v?Math.max(3,144*v/ceiling):2
    return `<rect x="${45.4+9.8*i}" y="${158-h}" width="7" height="${h}" rx="2.6"
      fill="${!v?'var(--line)':v===max?'var(--accent)':'url(#shade)'}"/>`
  }).join('')
  return `<svg viewBox="0 0 640 192" preserveAspectRatio="none" role="img" aria-label="Peak ${max} events per ${s.step} seconds">
    <defs><linearGradient id="shade" x1="0" y1="0" x2="0" y2="1">
      <stop stop-color="var(--accent)" stop-opacity=".92"/><stop offset="1" stop-color="var(--accent)" stop-opacity=".42"/>
    </linearGradient></defs>${axis}${bars}
    <rect id="marker" y="6" width="9.8" height="154" rx="4" fill="var(--accent)" opacity=".35" style="display:none"/></svg>`
}
const pct=v=>v==null?'—':v+'%'
function meters(metrics={}){
  return [['cpu','CPU','cpu'],['ram','Memory','memory'],['disk','System disk','disk']].map(([k,title,symbol])=>
    `<div class="meter ${k}"><div class="row between"><span class="row">${icon(symbol,16)}${title}</span><b>${pct(metrics[k])}</b></div>
      <div class="scale" style="--value:${metrics[k]??0}%"></div></div>`).join('')
}
export function health(h,view){
  const sources=Object.entries(h.sources||{})
  const active=sources.filter(([,s])=>s.state==='active').length
  $('#machine').innerHTML=icon('monitor',16)+esc(h.host)
  $('#stamp').textContent=Number.isFinite(h.ts)?clock(h.ts):''
  const badge=$('#badge')
  const good=active===sources.length && !!active && h.storage==='active' && !h.lost
  badge.className='row '+(good?'good':'warn')
  badge.innerHTML=icon('health',17)+(sources.length?active+'/'+sources.length+' sensors active':'Check sensor health')+icon('right',14)
  if(view==='overview'){
    $('#running').textContent=number(h.processes)
    $('#sockets').textContent=number(h.connections)
    $('#meters').innerHTML=meters(h.metrics)
  }else if(view==='health'){
    const previous=$('#health .scroll')
    $('#health').innerHTML=`<div class="split">
      <section class="panel"><div class="paneltop row between"><h2>Collector</h2>${tag(h.admin?'elevated':'standard')}</div>
        <div class="metrics">${[['Storage',h.storage],['Written this session',number(h.written)],['Buffered',number(h.buffered)],['Events lost',number(h.lost)]].map(([k,v])=>`<div><small>${k}</small><b>${esc(v)}</b></div>`).join('')}</div></section>
      <section class="panel"><div class="paneltop"><h2>System resources</h2></div>${meters(h.metrics)}</section>
    </div><section class="panel"><div class="paneltop row between"><h2>Telemetry sources</h2><small>${Number.isFinite(h.ts)?'Updated '+dateTime(h.ts):''}</small></div>
      <div class="scroll"><table><thead><tr><th>Source</th><th>Status</th><th>Events</th><th>Lost</th><th>Last event</th><th>Diagnostics</th></tr></thead>
      <tbody>${sources.map(([name,s])=>`<tr><td>${esc(name)}</td><td>${tag(s.state)}</td><td>${number(s.events)}</td><td>${number(s.lost)}</td><td>${s.last?clock(s.last):'—'}</td><td class="wrap">${esc(s.detail)}</td></tr>`).join('')}</tbody></table></div></section>`
    if(previous){
      $('#health .scroll').scrollLeft=previous.scrollLeft
      $('#health .scroll').scrollTop=previous.scrollTop
    }
  }
}
