import { $, esc, dateTime, clock, blank, tag, icon } from './common.js'
const action=(op,label,key='',style='')=>`<button class="${style}" data-op="${op}" data-key="${key}">${label}</button>`
const value=(n,i)=>n==null?'—':n.toLocaleString()+(i>1?'%':'')
const period=(r,step)=>clock(r.start)+' – '+clock(r.start+step)

function chart(data,i){
  const rows=data.recent.slice().reverse()
  if(!rows.length)return blank('Waiting for the first complete interval','The next full 10 seconds of observations will appear here.')
  const peak=Math.max(1,...rows.map(r=>r.values[i]||0),...rows.map(r=>r.medians[i]||0))
  const bars=rows.map(r=>{
    const current=r.values[i]
    const base=r.medians[i]
    const tooltip=period(r,data.step)+' · '+value(current,i)+' · '+r.state
    return `<button data-op="window" data-key="${r.start}" class="${r.state}" title="${esc(tooltip)}" aria-label="${esc(tooltip)}">
      <i style="height:${Math.max(1,100*(current||0)/peak)}%"></i>
      ${base==null?'':`<em style="bottom:${100*base/peak}%"></em>`}</button>`
  }).join('')
  return `<div class="bars" style="--slots:${rows.length}">${bars}</div><div class="row between times">
    <small>${clock(rows[0].start)}</small><small>Peak ${value(peak,i)}</small><small>${clock(rows.at(-1).start+data.step)}</small></div>`
}

export function render(ops,box){
  const d=ops.data
  const latest=d.recent[0]
  const ready=d.samples>=d.warmup
  const metric=ops.metric||0
  const flags=d.flagged.filter(r=>!r.reviewed)
  box.innerHTML=`<section class="panel">
    <div class="paneltop row between"><h2>Local baseline</h2>
    <div class="row">${action('refresh','Refresh')+ (ops.admin?action('resetModel','Reset baseline'):'')}</div></div>
    <div class="baseline">
      <div><small>Model status</small><b>${d.error?'Delayed':ready?'Ready':'Learning'}</b></div>
      <div><small>Training windows</small><b>${d.samples} <small>/ ${ready?d.capacity:d.warmup}</small></b></div>
      <div><small>Latest score</small><b>${latest?.score==null?'—':latest.score.toFixed(3)}</b></div>
      <div><small>Pending in recent flags</small><b>${flags.length}</b></div>
    </div>
    <div class="pad"><div class="scale" style="--value:${Math.min(100,100*d.samples/d.warmup)}%"></div>
    <p>${d.error?esc(d.error):ready?'Scores compare each interval with earlier activity. Flags are for review only.':
      'Scoring starts after '+d.warmup+' usable intervals, about five minutes. Missing readings extend learning time.'}</p></div>
    </section>
    <section class="panel">
      <div class="paneltop row between"><h2>Activity by 10-second interval</h2>
        <select id="metric" aria-label="Behavior metric">${d.features.map((f,i)=>`<option value="${i}" ${i===metric?'selected':''}>${esc(f)}</option>`).join('')}</select></div>
      <div id="behaviorChart">${chart(d,metric)}</div>
      <div class="footer row between"><small>Observed · Median markers in blue · Flagged intervals in amber</small><small>Select a bar to inspect</small></div>
    </section>
    <section class="panel">
      <div class="paneltop row between"><h2>Recent flags</h2><small>Latest 30</small></div>
      ${d.flagged.length?d.flagged.map(r=>`<button data-op="window" data-key="${r.start}" class="flag row between">
        <span>${dateTime(r.start)}</span><b>${r.reasons.map(i=>esc(d.features[i])).join(' · ')}</b>
        ${tag(r.reviewed?'Reviewed':'Pending')}${icon('right',16)}</button>`).join(''):blank('No flagged intervals',ready?'No retained intervals meet the review criteria.':'Learning from local observations.')}
    </section>
    <section class="panel"><div class="paneltop"><h2>How to read the score</h2></div>
      <p class="pad">An Isolation Forest with ${d.trees} trees measures unusual activity on this PC.
      Scores at or above ${d.threshold} need a meaningful increase in at least one measurement to raise a flag.
      A separate check catches large jumps even when past readings were flat.
      A score is not a probability of compromise. No response runs from a behavioral flag.</p></section>`
  $('#metric').onchange=e=>{
    ops.metric=Number(e.target.value)
    $('#behaviorChart').innerHTML=chart(d,ops.metric)
  }
}

export function inspect(ops,start){
  const d=ops.data
  const r=[...d.recent,...d.flagged].find(v=>v.start===Number(start))
  if(!r)throw Error('Refresh to load the latest intervals.')
  ops.window=r
  ops.sheet('Behavior · '+period(r,d.step),`
    <div class="row between">${tag(r.state)}<small>${dateTime(r.start)}</small></div>
    <section><h2>${esc(r.method||r.state)}</h2>
    <p>Score ${r.score==null?'unavailable':r.score.toFixed(4)} · ${r.samples} prior intervals · ${r.readings} seconds sampled</p>
    ${r.gaps.length?'<p class="error">'+esc(r.gaps.join(' · '))+'</p>':''}
    <div class="scroll"><table><thead><tr><th>Measurement</th><th>Observed</th><th>Median</th></tr></thead>
      <tbody>${d.features.map((f,i)=>`<tr><td>${esc(f)}</td><td class="${r.reasons.includes(i)?'spike':''}">${value(r.values[i],i)}</td><td>${value(r.medians[i],i)}</td></tr>`).join('')}</tbody></table></div></section>
    <section class="row">${action('windowEvents','View events',start)}
    ${r.state==='Flagged'&&ops.admin&&!r.reviewed?action('reviewWindow','Mark reviewed',start,'primary'):''}</section>
    ${r.reviewer?'<p>Reviewed by '+esc(r.reviewer)+' · '+dateTime(r.reviewed)+'</p>':''}`)
}
