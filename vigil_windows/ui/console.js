import { $, all, esc, esc as escapeHTML, icon, keyOf, number, clock, dateTime, tag, levels, loading, options, blank } from './common.js'
import { graph, processTree, endpoints, matchesNode, nodeName } from './inventories.js'
import { initOverview, health } from './overview.js'
import { Operations } from './operations.js'

const pages={
  overview:'Security overview', events:'Live monitoring', behavior:'Behavior analytics', alerts:'Alerts', incidents:'Incidents',
  processes:'Processes', network:'Network activity', changes:'File & registry activity',
  rules:'Detection rules', intel:'Threat intelligence', response:'Response center',
  health:'Sensor health', settings:'Settings', audit:'Audit log'
}
const categories=['process','network','dns','file','registry','auth','defender','metrics','image']
const state={version:0,span:60,account:null,ws:null,rows:[],collapsed:new Set()}
const eventPage=()=>['events','changes'].includes(state.view)
const paged=()=>eventPage()||state.view==='alerts'
const inventories=()=>['processes','network'].includes(state.view)
const body=$('#records tbody')
let renderOverview
const ops=new Operations(api,toast,changeView,state)

for(const area of ['#sidebar','#signin'])$(area).prepend($('#mark').content.cloneNode(true))
for(const id of ['menu','logout','manage','reload'])$('#'+id).innerHTML=icon(({manage:'settings',reload:'refresh'})[id]||id)
$('#demo').insertAdjacentHTML('afterbegin',icon('demo'))
$('.searchbox').insertAdjacentHTML('afterbegin',icon('search',16))
for(const b of all('[data-close]'))b.onclick=()=>b.closest('dialog').close()
$('nav').innerHTML=Object.entries(pages).map(([view,title])=>{
  const section={overview:'Workspace',processes:'Investigation',health:'System'}[view]
  return (section?`<h3>${section}</h3>`:'')+
    `<button class="navitem" data-go="${view}" data-view="${view}">${icon(view)}${view==='overview'?'Overview':view==='changes'?'File & registry':esc(title)}</button>`
}).join('')
// Search only navigation items available to the current account.
const finder=$('#jumpDialog'), query=$('#findPage'), matches=$('#matches')
$('#jump').insertAdjacentHTML('afterbegin',icon('search',16))
function findPages(){
  const term=query.value.toLowerCase().trim()
  const visible=Array.from(all('nav [data-view]')).filter(item=>
    !item.hidden && (item.textContent+' '+pages[item.dataset.view]).toLowerCase().includes(term))
  matches.innerHTML=visible.map(item=>`<button class="navitem" data-go="${item.dataset.view}">${item.innerHTML}</button>`).join('')
    || blank('No matching pages','Try another name.')
}
$('#jump').onclick=()=>{
  findPages()
  finder.showModal()
  query.focus()
}
finder.onclose=()=>{query.value=''}
query.oninput=findPages
finder.onkeydown=e=>{
  const items=[query,...matches.querySelectorAll('button')]
  if(e.key==='Enter'&&e.target===query){e.preventDefault();items[1]?.click()}
  if(e.key==='ArrowDown'||e.key==='ArrowUp'){
    e.preventDefault()
    items[(items.indexOf(e.target)+(e.key==='ArrowDown'?1:-1)+items.length)%items.length].focus()
  }
}
document.addEventListener('keydown',e=>{
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'&&state.account&&!$('dialog[open]')){
    e.preventDefault()
    $('#jump').click()
  }
})
function menu(open){
  $('#scrim').hidden=!open
  $('#sidebar').classList.toggle('open',open)
}
$('#menu').onclick=()=>menu(true)
$('#scrim').onclick=()=>menu(false)
document.addEventListener('keydown',e=>{if(e.key==='Escape')menu(false)})
document.addEventListener('click',e=>{
  const go=e.target.closest('[data-go]')
  if(go && state.account)changeView(go.dataset.go,go.dataset.target==='defender'?{category:'defender'}:{})
})
function theme(light){
  document.documentElement.classList.toggle('light',light)
  const toggle=$('#theme')
  toggle.innerHTML=icon(light?'moon':'sun')
  toggle.title='Switch to '+(light?'dark':'light')+' mode'
  toggle.setAttribute('aria-label', toggle.title)
  localStorage.setItem('vigil-theme',light?'light':'dark')
}
theme(localStorage.getItem('vigil-theme')==='light')
$('#theme').onclick=()=>theme(!document.documentElement.classList.contains('light'))
let timer
function toast(text){
 clearTimeout(timer)
 const target=$('dialog[open]')||document.body
 target.append($('#message'))
 $('#message').textContent=text
 timer=setTimeout(()=>$('#message').textContent='',5500)
}
function signOut(){
 const loggedIn=!!state.account
 state.account=null
 state.version++
 if(state.ws)state.ws.close()
 state.ws=null
 if(loggedIn){location.reload();return}
 for(const dialog of all('dialog'))dialog.close()
 $('#signin').hidden=false
 $('#workspace').hidden=true
 $('#login input').focus()
}
async function api(path,method='GET',body={}){
 const options={method,signal:AbortSignal.timeout(15000)}
 if(method!=='GET'){
   options.headers={'Content-Type':'application/json'}
   options.body=JSON.stringify(body)
 }
 const result=await fetch('/api/'+path,options)
 if(result.status===401&&path!=='login')signOut()
 const payload=await result.json()
 if(!result.ok)throw Error(payload.detail||'Request failed')
 return payload
}
function summarize(row){
 const d=row.details
 if(row.category==='metrics')return 'CPU '+d.cpu+'% · RAM '+d.ram+'% · Disk '+d.disk+'%'
 return d.path||d.remote||d.local||d.name||d['Threat Name']||d.Image||d.NewProcessName||d.QueryName||d.TargetUserName||d.User||d.key||d.TargetObject||d.TargetFilename||row.source
}
const views={
 alerts:{head:['Time','Severity','Detection','Technique','Events'],fields:r=>[clock(r.ts),r.severity,r.title,r.technique,r.evidence.length]},

 events:{head:['Time','Severity','Category','Action','PID','Evidence','Source'],fields:r=>[clock(r.ts),r.severity,r.category,r.action,r.pid,summarize(r),r.source]},
 changes:{head:['Time','Severity','Category','Action','Path or registry key','Source'],fields:r=>[clock(r.ts),r.severity,r.category,r.action,summarize(r),r.source]},
 processes:{head:['Process','PID','Parent PID','User','Signature','Command line','SHA-256'],fields:r=>[r.name,r.pid,r.ppid,r.user,r.signature,r.command,r.sha256]},
 network:{head:['Process','PID','Protocol','Local','Remote','State','DNS candidate','Scope','Country','Reputation'],
   fields:r=>[r.name,r.pid,r.protocol,r.local,r.remote,r.state,r.dns_candidates?.[0],r.scope,r.remote?r.country||'Unknown':null,r.remote?r.reputation||'Unrated':null]},
 audit:{head:['Time','Account','Action','Target'],fields:r=>[clock(r.ts),r.actor,r.action,r.target]}
}

function details(r,view=state.view){
  const drawer=$('#drawer')
  if(view==='processes'&&!r.sha256){
    r={...r,sha256:r.signature==='Pending'?'Inspection pending · reopen after the next scan':'Unavailable'}
  }
  $('#drawer h2').textContent=({processes:'Process details',network:'Connection details',alerts:'Alert evidence',rules:'Detection rule'})[view]||'Record details'
  $('#investigate').hidden=view!=='alerts'
  $('#quick').replaceChildren()
  function action(text,fn){
    const b=document.createElement('button')
    b.textContent=text
    b.onclick=fn
    $('#quick').append(b)
  }
  if(r.case_id)action('Open incident #'+r.case_id,()=>changeView('incidents',{number:r.case_id}))
  const indicator=r.sha256||r.remote_ip||r.context?.Remote||r.details?.sha256||r.details?.remote_ip
  if(indicator)action('Check intelligence',()=>changeView('intel',{indicator}))
  if(r.pid!=null){
    action('Events for PID '+r.pid,()=>changeView('events',{pid:r.pid}))
    if(view==='processes')action('View sockets',()=>changeView('network',{focus:node(r,'process')}))
  }
  if(view==='processes' && /^[a-f0-9]{64}$/i.test(r.sha256))action('Copy SHA-256',async()=>{
    try{await navigator.clipboard.writeText(r.sha256);toast('Hash copied')}
    catch{toast('Copy the hash from the SHA-256 field.')}
  })
  if(view==='network' && r.remote)action('Focus remote',()=>{
    drawer.close()
    focus(r,'remote')
  })
  const names={pid:'PID',ppid:'Parent PID',ts:'Time',sha256:'SHA-256',dns_candidates:'Possible DNS matches',command:'Command line',started:'Started',parent_started:'Parent started'}
  $('#drawer dl').innerHTML=Object.entries(r).map(([key,v])=>{
    if(v!=null&&['ts','started','parent_started'].includes(key))v=dateTime(v)
    if(v!=null&&typeof v==='object')v=JSON.stringify(v,null,2)
    return `<dt>${esc(names[key]||key.replaceAll('_',' '))}</dt><dd>${esc(v??'Unavailable')}</dd>`
  }).join('')
  if(view==='alerts')investigate(r)
  drawer.showModal()
}
function node(r,side){
  return {side,key:endpoints[side](r),name:nodeName(r,side)}
}
function focus(r,side){
  state.focus=node(r,side)
  table()
}
function filters(){
  const box=$('#filters')
  const labels=[state.pid!=null?'PID '+state.pid:null,state.focus?.name,
    state.end?dateTime(state.start)+' – '+clock(Math.ceil(state.end)):state.start?'Last 24 hours':null].filter(Boolean)
  box.hidden=!labels.length
  if(labels.length){
    box.innerHTML=esc(labels.join(' · '))+'<button>Clear filter ×</button>'
    box.querySelector('button').onclick=()=>{
      state.pid=state.focus=state.start=state.end=null
      if(paged())reload()
      else table()
    }
  }
}
function cell(value,key){
  if(key==='Severity')return tag(value)
  if(key==='Reputation'&&value)return '<span class="neutral">'+esc(value)+'</span>'
  return esc(value||value===0?value:null)
}
function table(){
  if(!views[state.view])return
  filters()
  const view=state.view, {head,fields}=views[view]
  const search=$('#search').value.trim().toLowerCase()
  const match=r=>!search||JSON.stringify(r).toLowerCase().includes(search)
  let rows
  if(view==='processes'){
    rows=processTree(state.rows,match,!!search,state.collapsed)
  }else{
    let filtered=state.rows.filter(match)
    if(view==='network'){
      const protocol=$('#protocol').value, status=$('#statusFilter')
      const states=[...new Set(state.rows.map(r=>r.state))].sort()
      if(status.value&&!states.includes(status.value))states.push(status.value)
      if(status.dataset.key!==states.join(',')){
        const before=status.value
        options(status,states,'All states')
        status.value=before
        status.dataset.key=states.join(',')
      }
      filtered=filtered.filter(r=>(!protocol||r.protocol===protocol)&&(!status.value||r.state===status.value)&&matchesNode(r,state.focus))
      graph($('#map'),filtered,focus)
    }
    if(view==='rules'&&$('#level').value)filtered=filtered.filter(r=>r.severity===$('#level').value)
    rows=filtered.map(r=>({r}))
  }
  state.displayed=rows
  const html=rows.map(({r,name},index)=>{
    const cells=fields(r).map((v,i)=>`<td title="${esc(v)}">${i===0&&name?name:cell(v,head[i])}</td>`)
    return `<tr tabindex="0" data-index="${index}">${cells.join('')}</tr>`
  }).join('')
  if(html!==state.lastTable){
    const active=body.contains(document.activeElement)?document.activeElement.closest('tr')?.dataset.index:null
    body.innerHTML=html
    state.lastTable=html
    if(active!=null)body.rows[active]?.focus({preventScroll:true})
  }
  $('#count').textContent=number(rows.length)+' shown · '+number(state.rows.length)+' loaded'
  $('#empty').hidden=!!rows.length
  if(!rows.length)$('#empty').innerHTML=blank('No matching records', state.rows.length||!$('#filters').hidden?'Change the filters or search term.':'Waiting for observations from this endpoint.')
  $('#older').hidden=!paged()||!state.more
}
body.onclick=e=>{
  const tr=e.target.closest('tr')
  if(!tr)return
  const r=state.displayed[tr.dataset.index].r
  const branch=e.target.closest('[data-branch]')
  if(!branch)return details(r)
  const key=branch.dataset.branch
  if(state.collapsed.has(key))state.collapsed.delete(key)
  else state.collapsed.add(key)
  table()
}
body.onkeydown=e=>{
  if(e.target.matches('tr') && ['Enter',' '].includes(e.key)){
    e.preventDefault()
    e.target.click()
  }
}
$('#collapse').onclick=()=>{state.collapsed=new Set(state.rows.map(keyOf));table()}
$('#expand').onclick=()=>{state.collapsed.clear();table()}
$('#search').oninput=()=>{state.collapsed.clear();table()}
$('#protocol').onchange=$('#statusFilter').onchange=table
$('#level').onchange=$('#category').onchange=()=>paged()?reload():table()
$('#reload').onclick=()=>reload()
$('#older').onclick=()=>{pause(true);reload(true)}
$('#pause').onclick=()=>pause(!state.paused)
function pause(value){
  state.paused=value
  // A live batch can render before its initial history request finishes.
  if(value&&state.rows.length){
    state.version++
    $('#older').disabled=false
  }
  $('#pause').innerHTML=icon(value?'demo':'pause',15)+(value?'Resume':'Pause')
  $('#notice').hidden=!value
  $('#notice').textContent='Display paused. Collection continues. Resume to load the latest records.'
  if(!value)reload()
}

function merge(rows){
  const unique=new Map([...state.rows,...rows].map(r=>[r.id,r]))
  state.rows=[...unique.values()].sort((a,b)=>b.id-a.id)
  if(!state.paused&&state.rows.length>500){
    state.rows.length=500
    state.more=true
  }
  table()
}
function accepts(r){
  return (!$('#level').value||r.severity===$('#level').value) &&
    (!$('#category').value||r.category===$('#category').value) &&
    (state.pid==null||r.pid===state.pid) && (!state.start||r.ts>=state.start) && (!state.end||r.ts<=state.end)
}
function pending(){
  state.rows=[]
  state.lastTable=''
  state.more=false
  body.replaceChildren()
  $('#count').textContent=''
  $('#empty').hidden=false
  $('#empty').innerHTML=loading
  $('#older').hidden=true
  $('#map').innerHTML=loading
  filters()
}
async function reload(older=false){
  if(!views[state.view])return
  const version=++state.version, inventoryRevision=state.inventoryRevision
  if(!older)pending()
  $('#older').disabled=true
  if(!older)$('#pause').disabled=true
  const params=new URLSearchParams()
  if(paged()){
    if($('#category').value)params.set('category',$('#category').value)
    else if(state.view==='changes')params.set('category','changes')
    if($('#level').value)params.set('severity',$('#level').value)
    if(state.pid!=null)params.set('pid',state.pid)
    if(state.start)params.set('start',state.start)
    if(state.end)params.set('end',state.end)
    if(older&&state.rows.length)params.set('before',state.rows.at(-1).id)
  }
  try{
    const rows=await api((eventPage()?'events':state.view)+'?'+params)
    if(version!==state.version)return
    if(paged()){
      state.more=rows.length===100
      merge(rows)
    }else if(inventoryRevision===state.inventoryRevision){
      state.rows=rows
      table()
    }
  }catch(e){
    if(version!==state.version)return
    if(!state.rows.length)$('#empty').innerHTML=blank('Could not load records','Select refresh to try again.')
    toast(e.message)
  }finally{
    if(version===state.version)$('#older').disabled=$('#pause').disabled=false
  }
}
function connection(message){
  $('#connection').className='pill '+(message==='Live'?'good':'warn')
  $('#connection').textContent=message
}
function connect(){
  if(state.ws)state.ws.close()
  connection('Connecting')
  const ws=new WebSocket('ws://'+location.host+'/ws?view='+state.view+'&span='+state.span)
  state.ws=ws
  ws.onopen=()=>{
    if(ws!==state.ws)return
    connection('Live')
    if(state.view==='behavior')ops.signal('behavior')
    if(!state.paused)reload()
  }
  ws.onmessage=e=>{
    if(ws!==state.ws)return
    const p=JSON.parse(e.data)
    if(p.type==='behavior'){
      ops.signal('behavior')
      if(p.window?.state==='Flagged')toast('Behavioral spike · Review Behavior analytics')
    }
    if(['response','policy','incident','detections'].includes(p.type))ops.signal(p.type)
    if(p.type==='heartbeat')health(p.health,state.view)
    if(p.type==='overview')renderOverview(p.summary)
    if(p.type==='alert')toast('Defender detected a threat. Review Defender events.')
    if(p.type==='detections'&&state.view!=='alerts')toast('Alert · '+p.alerts[0].title)
    if(state.paused)return
    if(p.type==='events' || (p.type==='detections'&&state.view==='alerts')){
      const items=(p.events||p.alerts).filter(accepts)
      if(items.length)merge(items)
    }
    if(p.type==='inventory' && p.view===state.view){
      state.inventoryRevision++
      state.rows=p.rows
      table()
    }
  }
  ws.onclose=e=>{
    if(ws!==state.ws||!state.account)return
    connection('Reconnecting')
    if(e.code===1008)return signOut()
    setTimeout(async()=>{
      if(state.ws!==ws||!state.account)return
      try{await api('me')}catch{if(!state.account)return}
      if(state.ws===ws)connect()
    },2000)
  }
}
function changeView(view,params={}){
  finder.close()
  $('#sensorSlot').append($('#badge'))
  $('#drawer').close()
  $('#inspect').close()
  menu(false)
  state.version++
  Object.assign(state,{view,paused:false,inventoryRevision:0,pid:params.pid,focus:params.focus,start:params.start,end:params.end})
  state.collapsed.clear()
  document.title='Vigil · '+pages[view]
  $('main h1').textContent=pages[view]
  for(const tab of all('[data-view]')){
    if(tab.dataset.view===view)tab.setAttribute('aria-current','page')
    else tab.removeAttribute('aria-current')
  }
  $('#notice').hidden=true
  $('#overview').hidden=view!=='overview'
  $('#health').hidden=view!=='health'
  $('#records').hidden=!views[view]
  $('#ops').hidden=!ops.supports(view)
  if(ops.supports(view)){
    ops.open(view,params)
  }else if(view==='overview'){
    renderOverview=initOverview(state.span,span=>{state.span=span;connect()},
      row=>details(row,'alerts'),level=>changeView('alerts',{level,start:Date.now()/1000-86400}),
      (start,end)=>changeView('events',{start,end}))
  }else if(view==='health'){
    $('#health').innerHTML=loading
  }else{
    $('#search').value=$('#protocol').value=$('#statusFilter').value=''
    $('#category').hidden=!eventPage()
    options($('#category'),view==='changes'?['file','registry']:categories,'All categories')
    if(params.category)$('#category').value=params.category
    $('#level').hidden=!paged()&&view!=='rules'
    options($('#level'),eventPage()?[...levels,'info']:levels,'All severities')
    $('#level').value=params.level||''
    $('#pause').hidden=!paged()&&!inventories()
    $('#pause').innerHTML=icon('pause',15)+'Pause'
    $('#protocol').hidden=$('#statusFilter').hidden=$('#map').hidden=view!=='network'
    $('#treeControls').hidden=view!=='processes'
    $('#tabletitle').textContent=({processes:'Process tree',network:'Sockets',events:'Endpoint events',changes:'Change history'})[view]||pages[view]
    $('#footnote').textContent=({
      network:'DNS matches are cache candidates. Country and reputation use local labels.',
      processes:'Select a process for details. Missing parent information places a process at the root.',
      events:'Severity reflects detections on the triggering event. PID filters can include reused IDs.',
      changes:'Includes monitored folders and startup registry keys.',
      alerts:'Select an alert to inspect the events that triggered it.',
      rules:'Select a rule to inspect its coverage.',
      audit:'Latest 100 audit entries.'
    })[view]
    $('#records thead').innerHTML='<tr>'+views[view].head.map(k=>'<th>'+k+'</th>').join('')+'</tr>'
    pending()
  }
  window.scrollTo(0,0)
  connect()
}
function signedIn(actor){
  state.account=actor
  $('#identity').innerHTML='<b>'+esc(actor.name)+'</b><small>'+esc(actor.role)+(actor.service?' · Service':'')+'</small>'
  $('.avatar').textContent=actor.name.slice(0,1).toUpperCase()
  $('#manage').hidden=$('[data-view="settings"]').hidden=$('[data-view="audit"]').hidden=actor.role!=='admin'
  $('#signin').hidden=true
  $('#workspace').hidden=false
  changeView('overview')
}
$('#login').onsubmit=async e=>{
 e.preventDefault()
 const form=e.target, button=form.querySelector('button')
 button.disabled=true
 button.textContent='Signing in…'
 try{
   const actor=await api('login','POST',Object.fromEntries(new FormData(form)))
   form.reset()
   form.querySelector('.error').textContent=''
   signedIn(actor)
 }catch(error){
   form.querySelector('.error').textContent=error.message
 }finally{
   button.disabled=false
   button.textContent='Sign in'
 }
}
$('#logout').onclick=async()=>{
 try{await api('logout','POST');signOut()}catch(e){toast(e.message)}
}
async function accounts(){
 const users=await api('users')
 $('#accounts').innerHTML=users.map(user=>{
   const action=user.disabled?'Enable':'Disable'
   const button=user.name===state.account.name?'': '<button data-account="'+escapeHTML(user.name)+'" data-disable="'+(!user.disabled)+'">'+action+'</button>'
   return '<div class="row between"><span>'+escapeHTML(user.name)+' · '+escapeHTML(user.role)+'</span>'+button+'</div>'
 }).join('')
}
const adminMessage=text=>$('#admin .error').textContent=text
async function investigate(record){
 const box=$('#evidence')
 box.dataset.id=record.id
 box.textContent='Loading evidence…'
 $('#result').textContent=''
 $('#allow').reset()
 const entries=Object.entries(record.context)
 $('#allow').hidden=state.account.role!=='admin'||!entries.length
 $('#scope').replaceChildren(...entries.map(([k,v])=>new Option(k+' = '+v,k)))
 $('#allow').onsubmit=async e=>{
   e.preventDefault()
   const field=$('#scope').value
   try{
     await api('allowlist','POST',{rule:record.rule_id,field,value:record.context[field],reason:$('#reason').value})
     $('#result').textContent='Exception saved. Manage it in Administration.'
   }catch(error){$('#result').textContent=error.message}
 }
 try{
   const events=await api('alerts/'+record.id+'/evidence')
   if(box.dataset.id!==String(record.id))return
   box.innerHTML=events.map(event=>'<details><summary>'+escapeHTML(new Date(event.ts*1000).toLocaleString()+' · '+event.action+' · '+event.source)+'</summary><pre>'+escapeHTML(JSON.stringify(event,null,2))+'</pre></details>').join('')
   if(events.length<record.evidence.length)box.append('Some events have expired.')
 }catch(error){box.textContent=error.message}
}
async function exceptions(){
 const rows=await api('allowlist')
 $('#exceptions').innerHTML=rows.map(r=>'<p>'+escapeHTML(r.rule_id+' · '+r.field+' = '+r.value+' · '+r.reason)+'</p><button data-remove="'+r.id+'">Remove exception</button>').join('')||'<p>No active exceptions</p>'
}
$('#exceptions').onclick=async e=>{
 if(!e.target.dataset.remove)return
 try{
   await api('allowlist/'+e.target.dataset.remove,'DELETE')
   await exceptions()
 }catch(error){adminMessage(error.message)}
}
$('#manage').onclick=async()=>{
 adminMessage('')
 try{
   await accounts()
   await exceptions()
   $('#retention input').value=(await api('settings')).days
   $('#admin').showModal()
 }catch(e){toast(e.message)}
}
$('#accounts').onclick=async e=>{
 const {account,disable}=e.target.dataset
 if(!account)return
 try{
   await api('users/'+encodeURIComponent(account),'PATCH',{disabled:disable==='true'})
   await accounts()
   adminMessage('Access updated.')
 }catch(error){adminMessage(error.message)}
}
$('#add').onsubmit=async e=>{
 e.preventDefault()
 try{
   await api('users','POST',Object.fromEntries(new FormData(e.target)))
   e.target.reset()
   await accounts()
   adminMessage('Account created.')
 }catch(error){adminMessage(error.message)}
}
$('#retention').onsubmit=async e=>{
 e.preventDefault()
 try{
   await api('settings','PUT',{days:Number($('#retention input').value)})
   adminMessage('Retention saved.')
 }catch(error){adminMessage(error.message)}
}
api('me').then(signedIn).catch(signOut)
