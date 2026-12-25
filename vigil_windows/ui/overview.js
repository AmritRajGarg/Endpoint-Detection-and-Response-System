import { $, esc, icon, number, clock, dateTime, tag, levels, navigateButton, loading, blank } from './common.js'

const stat = (name,title,foot,symbol,go) => `
  <button class="panel stat ${name}" ${go?'data-go="'+go+'"':'id="riskInfo" aria-label="How endpoint risk is calculated"'}>
    <span class="row between">${title}<i>${icon(symbol,18)}</i></span>
    <strong id="${name}">—</strong><small>${foot}</small>
  </button>`

const period = '<small>Last 24 hours</small>'
export function initOverview(span, changeSpan, openAlert, filter){
  $('#overview').innerHTML=`
    <div class="cards">
      ${stat('risk','Endpoint risk','Last 24 hours','info')}
      ${stat('rate','Events / sec','10-second average','events','events')}
      ${stat('running','Processes','Currently running','processes','processes')}
      ${stat('sockets','Connections','TCP and UDP sockets','network','network')}
    </div>
    <div class="split">
      <section class="panel plot">
        <div class="paneltop row between">
          <h2>Telemetry volume</h2>
          <div class="group" id="range">
            ${[60,300,3600].map((v,i)=>`<button data-span="${v}" aria-pressed="${v===span}">${['1 min','5 min','1 hr'][i]}</button>`).join('')}
          </div>
        </div>
        <div class="row key" id="legend"></div>
        <div id="chart">${loading}</div><output hidden id="tip"></output>
      </section>
      <section class="panel">
        <div class="paneltop row between"><h2>Alert severity</h2>${period}</div>
        <div id="distribution">${loading}</div>
      </section>
      <section class="panel">
        <div class="paneltop row between">
          <h2>Recent alerts</h2>
          <div class="group" id="which"><button aria-pressed="true">All</button><button aria-pressed="false">Critical</button></div>
        </div>
        <div id="recent">${loading}</div>
        <div class="footer row between">${period}${navigateButton('alerts','View all alerts')}</div>
      </section>
      <section class="panel">
        <div class="paneltop row between"><h2>System resources</h2>${navigateButton('health','Health')}</div>
        <div id="meters">${loading}</div>
      </section>
    </div>`
  let current, critical=false
  function select(group,button){
    for(const b of group.children)b.setAttribute('aria-pressed',String(b===button))
  }
  $('#range').onclick=e=>{
    if(!e.target.dataset.span)return
    select(e.currentTarget,e.target)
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
    list.innerHTML=rows.map(r=>`<button class="alertline">${tag(r.severity)}
      <b>${esc(r.title)}</b><span>${esc(r.technique)}</span><time>${clock(r.ts)}</time>${icon('right',15)}</button>`).join('')||
      blank(critical?'No critical alerts':'No rule alerts','No matching detections in the last 24 hours.')
    Array.from(list.children).forEach((b,i)=>{if(rows[i])b.onclick=()=>openAlert(rows[i])})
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
  let cursor=null
  $('#chart').onpointermove=e=>{
    const rect=e.currentTarget.getBoundingClientRect()
    cursor=(e.clientX-rect.left)/rect.width
    if(current)tooltip()
  }
  $('#chart').onpointerleave=()=>{cursor=null;$('#tip').hidden=true}
  function tooltip(){
    if(cursor===null)return
    const i=Math.min(59,Math.max(0, Math.round((cursor*640-42)/580*59)))
    const tip=$('#tip')
    tip.hidden=false
    tip.style.left=Math.min(78,Math.max(22,cursor*100))+'%'
    tip.textContent=clock(current.end-(60-i)*current.step)+' · '+number(current.series[i])+' events'
    $('#marker').setAttribute('x1',42+i*580/59)
    $('#marker').setAttribute('x2',42+i*580/59)
  }
  return s=>{
    current=s
    $('#risk').innerHTML=`${s.risk}<em>/ 100</em>`
    $('#riskInfo small').innerHTML=`<span class="scale" style="--value:${s.risk}%;--tone:var(--${s.risk>=85?'critical':s.risk>=55?'high':s.risk>=25?'medium':'accent'})"></span>24 hours`
    $('#rate').textContent=s.rate.toFixed(1)
    const sum=s.series.reduce((a,b)=>a+b,0)
    $('#legend').textContent=number(sum)+' events · '+s.step+'s intervals'
    $('#chart').innerHTML=plot(s)
    tooltip()
    const box=$('#distribution'), key=JSON.stringify(s.severity)
    if(key!==box.dataset.counts){
      box.dataset.counts=key
      box.innerHTML=donut(s.severity)
      box.querySelectorAll('button').forEach(b=>b.onclick=()=>filter(b.dataset.level))
    }
    recent()
  }
}

function plot(s){
  const peak=Math.max(4,...s.series)
  const unit=10**Math.floor(Math.log10(peak/4))
  const ceiling=Math.ceil(peak/4/unit)*unit*4
  const points=s.series.map((v,i)=>[(42+580*i/59).toFixed(2),(164-148*v/ceiling).toFixed(2)])
  const line=points.map(p=>p.join(',')).join(' ')
  const axis=[0,1,2,3,4].map(i=>{
    const y=164-i*37
    const time=clock(s.end-s.step*(60-Math.round(i*59/4)))
    return `<path d="M42 ${y}H622" stroke="var(--line)" stroke-dasharray="4 4"/>
      <text x="31" y="${y+4}" text-anchor="end">${number(ceiling*i/4)}</text>
      <text x="${42+i*145}" y="190" text-anchor="${i===0?'start':i===4?'end':'middle'}">${time}</text>`
  }).join('')
  return `<svg viewBox="0 0 640 198" role="img" aria-label="Event counts over time, peak ${Math.max(...s.series)} per ${s.step} seconds">
    <defs><linearGradient id="shade" x1="0" y1="0" x2="0" y2="1">
      <stop stop-color="var(--accent)" stop-opacity=".34"/><stop offset="1" stop-color="var(--accent)" stop-opacity=".01"/>
    </linearGradient></defs>${axis}
    <polygon points="42,164 ${line} 622,164" fill="url(#shade)"/>
    <polyline points="${line}" stroke="var(--accent)" stroke-width="2.4" stroke-linejoin="round" fill="none"/>
    <circle cx="622" cy="${points.at(-1)[1]}" r="4" fill="var(--accent)"/>
    <line id="marker" y1="12" y2="164" stroke="currentColor" stroke-dasharray="3 4"/></svg>`
}
function donut(counts){
  const total=levels.reduce((sum,l)=>sum+counts[l],0)
  let start=0
  const stops=levels.filter(l=>counts[l]).map(l=>{
    const end=start+counts[l]/total*360
    const stop=`var(--${l}) ${start}deg ${end}deg`
    start=end
    return stop
  })
  return `<div class="ring" style="background:${total?'conic-gradient('+stops.join(',')+')':'var(--line)'}">
    <div><strong>${number(total)}</strong><small>Alerts</small></div></div>
    <div class="legend">${levels.map(l=>`<button class="row between ${l}" data-level="${l}"><span>${l}</span><b>${number(counts[l])}</b></button>`).join('')}</div>`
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
  $('#stamp').textContent=clock(h.ts)
  const badge=$('#badge')
  const good=active===sources.length && !!active && h.storage==='active' && !h.lost
  badge.className='row '+(good?'good':'warn')
  badge.innerHTML=icon('health',17)+active+'/'+sources.length+' sensors active'+icon('right',14)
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
    </div><section class="panel"><div class="paneltop row between"><h2>Telemetry sources</h2><small>Updated ${dateTime(h.ts)}</small></div>
      <div class="scroll"><table><thead><tr><th>Source</th><th>Status</th><th>Events</th><th>Lost</th><th>Last event</th><th>Diagnostics</th></tr></thead>
      <tbody>${sources.map(([name,s])=>`<tr><td>${esc(name)}</td><td>${tag(s.state)}</td><td>${number(s.events)}</td><td>${number(s.lost)}</td><td>${s.last?clock(s.last):'—'}</td><td class="wrap">${esc(s.detail)}</td></tr>`).join('')}</tbody></table></div></section>`
    if(previous){
      $('#health .scroll').scrollLeft=previous.scrollLeft
      $('#health .scroll').scrollTop=previous.scrollTop
    }
  }
}
