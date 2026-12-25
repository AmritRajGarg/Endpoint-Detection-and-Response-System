import { $, esc, loading, tag, icon, blank, dateTime } from './common.js'
import * as behavioral from './behavior.js'

const labels={off:'No action',notify:'Desktop notification',scan:'Defender quick scan',
  terminate:'Terminate process',block:'Block outbound IP',quarantine:'Quarantine file',
  restore:'Restore file',unblock:'Remove IP block'}
const statuses=['New','Investigating','Resolved','False Positive']
const views=['incidents','rules','intel','response','settings','behavior']
const options=(items,selected)=>items.map(x=>`<option value="${esc(x)}" ${x===selected?'selected':''}>${esc(labels[x]||x)}</option>`).join('')
const btn=(action,label,id='',style='')=>`<button type="button" data-op="${action}" data-key="${esc(id)}" class="${style}">${esc(label)}</button>`
const panel=(title,content,controls='')=>`<section class="panel"><div class="paneltop row between"><h2>${esc(title)}</h2>${controls}</div>${content}</section>`
const code=value=>`<pre>${esc(typeof value==='string'?value:JSON.stringify(value,null,2))}</pre>`
const search=`<input id="opsSearch" type="search" aria-label="Search" placeholder="Search loaded records">`
const fields=data=>`<dl>${Object.entries(data).map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(typeof v==='object'?JSON.stringify(v):v)}</dd>`).join('')}</dl>`
const table=(head,rows)=>rows.length?`<div class="scroll"><table><thead><tr>${head.map(k=>'<th>'+esc(k)+'</th>').join('')}</tr></thead><tbody>${rows.map(cells=>'<tr>'+cells.map(v=>'<td>'+v+'</td>').join('')+'</tr>').join('')}</tbody></table></div>`:blank('No matching records')
const error=e=>`<p class="error" role="alert">${esc(e.message)}</p>`

function confirmAction(text, label){
  const box=$('#confirmAction')
  $('#confirmAction p').textContent=text
  const ok=$('#confirmAction .primary')
  ok.textContent=label
  return new Promise(resolve=>{
    box.returnValue=''
    ok.onclick=()=>box.close('accept')
    box.onclose=()=>resolve(box.returnValue==='accept')
    box.showModal()
    $('#confirmAction [data-close]').focus()
  })
}
export class Operations{
  constructor(api,toast,go,state){
    Object.assign(this,{api,toast,go,state,sequence:0})
    for(const node of [$('#ops'),$('#sheet')]){
      node.onclick=e=>{
        const b=e.target.closest('[data-op]')
        if(!b)return
        this.run(b,()=>this.click(b.dataset.op,b.dataset.key))
      }
      node.onsubmit=e=>{
        e.preventDefault()
        this.run(e.submitter,()=>this.submit(e.target))
      }
    }
  }
  supports(view){return views.includes(view)}
  get admin(){return this.state.account?.role==='admin'}
  get view(){return this.state.view}
  async run(button,task){
    if(button)button.disabled=true
    try{await task()}catch(e){this.toast(e.message)}
    finally{if(button)button.disabled=false}
  }
  sheet(title,html){
    $('#sheetTitle').textContent=title
    $('#sheet').innerHTML=html
    if(!$('#inspect').open)$('#inspect').showModal()
    $('#inspect').scrollTop=0
  }
  signal(kind){
    if(this.view==='behavior'&&kind==='behavior'){
      const sequence=this.sequence
      this.api('behavior').then(data=>{
        if(this.view!=='behavior'||this.sequence!==sequence)return
        this.data=data
        this.behavior($('#ops'))
      }).catch(e=>this.toast(e.message))
      return
    }
    const event={incidents:['incident','detections','response'],rules:['policy'],response:['response','policy','incident','detections']}
    if(!event[this.view]?.includes(kind))return
    const refresh=$('#ops [data-op="refresh"]')
    if(refresh)refresh.textContent='Refresh updates'
    if(this.view==='response'&&!this.before){
      clearTimeout(this.timer)
      this.timer=setTimeout(()=>{
        if(this.view==='response'&&!this.before)this.refreshJobs().catch(e=>this.toast(e.message))
      },300)
    }
  }
  async open(view, params={}){
    const seq=++this.sequence
    const box=$('#ops')
    box.innerHTML=loading
    this.filter=''
    this.before=params.before
    this.status=params.status||''
    const route={incidents:'incidents', rules:'rules', intel:'intel/recent', response:'responses',settings:'intel/settings',behavior:'behavior'}
    const args=new URLSearchParams()
    if(this.before)args.set('before',this.before)
    if(this.status)args.set('status',this.status)
    try{
      const data=await this.api(route[view]+'?'+args)
      if(seq!==this.sequence||view!==this.view)return
      this.data=data
      this[view](box)
      if(params.number)await this.showCase(params.number)
      if(params.indicator)await this.lookup(params.indicator)
    }catch(e){
      if(seq===this.sequence)box.innerHTML=error(e)+btn('refresh','Try again')
    }
  }
  page(){
    return `<div class="footer row between"><small>Up to 100 per page</small><div class="row">
      ${this.before?btn('first','Newest'):''}${this.data.more?btn('older','Older'):''}</div></div>`
  }
  behavior(box){behavioral.render(this,box)}
  incidents(box){
    box.innerHTML=`<div class="panel row tools">${search}
      <select id="caseFilter" aria-label="Incident status"><option value="">All statuses</option>${options(statuses,this.status)}</select>
      ${btn('refresh','Refresh')}</div><div id="caseList"></div>`
    $('#caseFilter').onchange=e=>this.open('incidents',{status:e.target.value})
    const draw=()=>{
      const rows=this.data.items.filter(r=>JSON.stringify(r).toLowerCase().includes($('#opsSearch').value.toLowerCase()))
      $('#caseList').innerHTML=panel('Incident queue',table(['Incident','Status','Severity','Scope','Rules','Alerts','Latest alert'],
        rows.map(r=>[btn('case','#'+r.id,r.id,'plain'),tag(r.status),
          tag(r.severity),esc(r.cluster),esc(r.rules),r.total,esc(dateTime(r.updated))]))+this.page(),
        '<small>Groups alerts within 15 minutes of one another</small>')
    }
    $('#opsSearch').oninput=draw
    draw()
  }
  async showCase(id){
    this.sheet('Incident #'+id,loading)
    const data=await this.api('incidents/'+id)
    if(this.view!=='incidents'||!$('#inspect').open)return
    this.current=data
    const records=data.timeline.map(r=>{
      const title={Event:r.action,Context:r.action,Alert:r.title,Review:r.status,Response:labels[r.operation],Outcome:r.result}[r.kind]
      return `<details class="moment"><summary><small>${dateTime(r.ts)} · ${esc(r.kind)} #${r.id}</small>
        <b>${esc(title)}</b>${r.technique?' '+tag(r.severity)+' '+esc(r.tactic+' · '+r.technique):''}</summary>${code(r)}</details>`
    }).join('')
    const exports=['json','html','pdf'].map(k=>`<a download href="/api/incidents/${id}/report/${k}">${k.toUpperCase()} ↓</a>`).join('')
    this.sheet('Incident #'+id,`
      <div class="row between"><b>${esc(data.status)}</b><div class="row exports">${exports}</div></div>
      <p class="wrap">${esc(data.cluster)}</p>
      ${this.admin?`<form id="caseForm">
        <label>Status<select id="caseStatus">${options([data.status,...data.transitions],data.status)}</select></label>
        <label>Investigation note<textarea id="caseNote" maxlength="1024" placeholder="Record findings or a reason for closing"></textarea></label>
        <button>Save investigation</button></form>`:''}
      <section><h2>Related alerts</h2>${data.alerts.map(a=>`<div class="linked">
        <b>${tag(a.severity)} ${esc(a.title)}</b><small>${esc(a.tactic+' · '+a.technique)} · #${a.id}</small>
        ${a.context.Remote?btn('lookup','Check '+a.context.Remote,a.context.Remote):''}
        ${this.admin&&!this.state.account.service&&['New','Investigating'].includes(data.status)?`<div class="row"><select aria-label="Response action" id="action${a.id}">${options(['notify','scan',...({process:['terminate'],network:['block'],file:['quarantine']}[a.category]||[])])}</select>${btn('request','Request action',a.id)}</div>`:''}</div>`).join('')}</section>
      <section><h2>Evidence timeline</h2>
        <p>Evidence, review history and responses. Context shows nearby events for the same verified process instance.</p>
        ${data.missing.length?'<p class="error">Expired event IDs · '+esc(data.missing.join(', '))+'</p>':''}
        ${records}</section>`)
  }
  rules(box){
    box.innerHTML=`<div class="panel row tools">${search}
      <select id="ruleFilter" aria-label="Rule state"><option>All rules</option><option>Enabled</option><option>Disabled</option><option>Custom</option></select>
      ${this.admin?btn('new','Create rule','','primary')+btn('exceptions','Exceptions'):''}${btn('refresh','Refresh')}</div>
      <div id="heat"></div><div id="ruleList"></div>`
    $('#ruleFilter').onchange=$('#opsSearch').oninput=()=>this.drawRules()
    this.drawRules()
  }
  drawRules(){
    const enabled=this.data.filter(r=>r.enabled)
    const tactics=[...new Set(this.data.map(r=>r.tactic))].sort()
    const heat=tactics.map(t=>{
      const subset=this.data.filter(r=>r.tactic===t)
      const tiles=[...new Set(subset.map(r=>r.technique))].sort().map(k=>{
        const n=subset.filter(r=>r.enabled&&r.technique===k).length
        return btn('tile',k+' · '+n,k,'tile heat'+Math.min(3,n)+(this.filter===k?' selected':''))
      })
      return `<div><small>${esc(t)}</small><div class="row">${tiles.join('')}</div></div>`
    }).join('')
    $('#heat').innerHTML=panel('MITRE ATT&CK coverage',`<div class="tiles">${heat}</div>
      <div class="footer row between"><small>Enabled rules per mapped technique · Select a tile to filter</small>
      ${this.filter?btn('tile','Clear '+this.filter):''}</div>`,`<small>${enabled.length} of ${this.data.length} enabled</small>`)
    const q=$('#opsSearch').value.toLowerCase(), f=$('#ruleFilter').value
    const rows=this.data.filter(r=>(!this.filter||r.technique===this.filter)&&
      (f==='All rules'||(f==='Enabled'&&r.enabled)||(f==='Disabled'&&!r.enabled)||(f==='Custom'&&r.custom))&&
      JSON.stringify(r).toLowerCase().includes(q))
    $('#ruleList').innerHTML=panel('Rule library',table(['Rule','Level','Source','Technique','Response','State'],
      rows.map(r=>[btn('edit',r.title,r.rule_id,'plain'),tag(r.severity),esc(r.category),esc(r.technique),esc(labels[r.response]),
        this.admin?btn('toggle',r.enabled?'Enabled':'Disabled',r.rule_id,r.enabled?'enabled':''):r.enabled?'Enabled':'Disabled'])))
  }
  edit(rule,copy=false){
    const newRule=!rule||copy
    const source=rule?rule.yaml.replace(/^id: (.+)$/m,copy?'id: custom-$1':'id: $1'):
      'title: PowerShell launch review\nid: custom-powershell\nlevel: low\nlogsource: {product: windows, category: process}\ntags: [attack.execution, attack.t1059.001]\ndetection:\n  selection:\n    Name: powershell.exe\n  condition: selection'
    this.editing=newRule?null:rule
    this.sheet(newRule?'Create detection rule':rule.title,`
      ${rule&&!copy?`<div class="row">${tag(rule.severity)} ${esc(rule.tactic+' · '+rule.technique)}</div>`:''}
      ${this.admin&&!this.state.account.service&&rule&&!newRule?`<form id="ruleResponse">
        <label>When this enabled rule matches<select id="assignment">${options(rule.actions,rule.response)}</select></label>
        <button>Save response policy</button></form>`:''}
      <form id="editor"><label>Sigma-style YAML<textarea id="yaml" maxlength="6000" spellcheck="false" rows="16"
        ${this.admin&&(newRule||rule.custom)?'':'readonly'}>${esc(source)}</textarea></label>
      ${this.admin?`<label>Test events · JSON object or array<textarea id="sample" rows="4" maxlength="12000" spellcheck="false" placeholder="Leave blank to replay up to 500 recent events">${rule?'':'{"details":{"name":"powershell.exe"}}'}</textarea></label>
        <div class="row">${btn('test','Test rule')}${newRule||rule.custom?'<button class="primary">Save rule</button>':btn('clone','Duplicate to edit')}</div>
        <div id="testResult" role="status"></div>
        <small>Tests ignore exceptions and cannot trigger responses. Saving YAML resets the assigned response. New rules start disabled.</small>`:''}</form>`)
  }
  async test(){
    $('#testResult').innerHTML=loading
    try{
      const result=await this.api('rules/test','POST',{source:$('#yaml').value,sample:$('#sample').value})
      $('#testResult').innerHTML=`<b>${result.matches.length} ${result.matches.length===1?'match':'matches'} from ${result.tested} events</b>`+code(result.matches)
      return result.rule.rule_id
    }catch(e){$('#testResult').innerHTML=error(e);throw e}
  }

  intel(box){
    box.innerHTML=panel('Indicator lookup',`<form class="row tools" id="lookup">
      <input id="indicator" required maxlength="253" aria-label="Indicator" placeholder="SHA-256, IP address or domain">
      <button class="primary">Check locally</button></form>
      <div class="footer"><small>External requests require a configured key and confirmation. Files stay on this PC.</small></div>`,
      this.admin?btn('settings','Provider settings'):'')+
      '<div id="findings" hidden></div>'+panel('Recently inspected images',table(['Last seen','Image','Signature','SHA-256'],
        this.data.map(r=>[dateTime(r.ts),esc(r.path),esc(r.signature),btn('lookup',r.digest,r.digest,'plain')])))
  }
  async lookup(value,provider=null,scan=false){
    const box=$('#findings')
    $('#indicator').value=value
    box.hidden=false
    box.innerHTML=loading
    try{
      const r=await this.api(scan?'intel/scan':'intel','POST',{indicator:value,provider})
      const actions=this.admin?r.providers.map(p=>btn('external',p,p)).join('')+
        (r.local.digest?btn('yara','Scan locally with YARA'):''):''
      const cached=Object.entries(r.cached).map(([k,v])=>`<div><h2>${esc(k)}</h2>
        <small>${dateTime(v.ts)} · ${v.stale?'Older than six hours':'Cached'}</small>${fields(v.result)}</div>`).join('')
      box.innerHTML=panel(r.indicator,`<div class="intelGrid"><div><h2>Local evidence</h2>
        ${Object.keys(r.local).length?fields(r.local):'<p>No local image or address labels found.</p>'}</div>${cached}</div>
        <div class="footer row">${actions}</div>`)
      this.value=r.indicator
    }catch(e){box.innerHTML=error(e)}
  }
  settings(box){
    const {providers,yara}=this.data
    box.innerHTML=panel('Session security','<div class="pad row">'+btn('revoke','Sign out other sessions')+'<small>Keep this session active and revoke all others for your account.</small></div>')+
      panel('Intelligence providers',`<div class="pad"><p>Keys are encrypted for this Windows account. Each lookup shares only the selected indicator with the chosen provider.</p>
      ${Object.entries(providers).map(([p,active])=>`<form class="provider row" data-provider="${p}">
        <label>${p} · ${active?'Configured':'No key'}<input type="password" required name="key" maxlength="512" autocomplete="new-password" placeholder="Enter a new API key"></label>
        <button>Save key</button>${active?btn('clear','Remove',p):''}</form>`).join('')}</div>`)+
      panel('Local YARA rules',`<form class="pad" id="yaraForm"><p>The default rule identifies Windows executable headers. A match alone does not establish malicious behavior.</p>
      <textarea id="yaraText" rows="7" aria-label="Local YARA rules" maxlength="6000" spellcheck="false">${esc(yara)}</textarea>
      <div class="row"><button>Validate and save</button>${btn('resetYara','Restore default')}</div></form>`)+
      panel('Monitoring and access',`<div class="pad row">${btn('manage','Accounts, exceptions and retention')+btn('response','Response and notification policies')}
        <a href="/preview" target="_blank" rel="noopener">Open separate demo ↗</a></div>`)
  }
  response(box){
    const mode=this.data.mode
    const help={Monitor:'Record events and alerts. No response actions are scheduled.',
      Assisted:'Each requested or rule-based action waits for administrator approval.',
      Automatic:'Only explicitly assigned rules run automatically. Manual requests still require review.'}
    box.innerHTML=panel('Operating mode',`<div class="modes">${Object.entries(help).map(([name,detail])=>`
      <button data-op="mode" data-key="${name}" aria-pressed="${name===mode}" ${!this.admin||name===mode?'disabled':''}>
        ${icon(name==='Monitor'?'monitor':name==='Assisted'?'health':'response',22)}
        <b>${name}</b><small>${detail}</small></button>`).join('')}</div>
      <div class="footer row between"><small>Changing modes clears rule assignments and cancels waiting actions. Running actions may finish.</small>
      ${this.admin?btn('policies','Assign rules'):''}</div>`,tag(mode))+
      '<div id="jobs"></div>'
    this.drawJobs()
    if(this.state.account.service){
      box.querySelectorAll('.modes button,[data-op="policies"]').forEach(b=>b.disabled=true)
      box.querySelector('.footer small').textContent='Background service · Monitoring only. Open desktop Vigil to respond.'
    }
  }
  drawJobs(){
    const rows=this.data.items.map(j=>{
      const actions=this.admin&&j.status==='Pending'?btn('approve','Review',j.id,'enabled')+btn('reject','Reject',j.id):
        this.admin&&j.status==='Completed'&&['block','quarantine'].includes(j.operation)&&(!j.recovery||['Failed','Interrupted'].includes(j.recovery))?
          btn('undo',j.operation==='block'?'Unblock':'Restore',j.id):''
      return [btn('job','#'+j.id,j.id,'plain'),dateTime(j.ts),esc(labels[j.operation]),btn('gotoCase','#'+j.case_id,j.case_id,'plain'),
       esc(j.actor),tag(j.status),esc(j.result),'<div class="row">'+actions+'</div>']
    })
    $('#jobs').innerHTML=panel('Approval queue and history',table(['Action','Requested','Operation','Incident','By','Status','Outcome','Review'],rows)+this.page(),btn('refresh','Refresh'))
  }
  async refreshJobs(){
    const result=await this.api('responses')
    if(this.view!=='response'||this.before||!$('#jobs'))return
    const redraw=result.mode!==this.data.mode
    this.data=result
    if(redraw)this.response($('#ops'))
    else this.drawJobs()
  }
  job(id){
    const job=this.data.items.find(j=>String(j.id)===id)
    this.jobRecord=job
    this.sheet('Action #'+id,`<div class="row">${tag(job.status)} ${esc(labels[job.operation])}</div>
      ${fields({rule:job.rule_id,actor:job.actor,reviewer:job.reviewer,mode:job.mode,outcome:job.result})}
      <section><h2>Verified target</h2>${code(job.target)}</section>
      ${this.admin&&job.status==='Pending'?`<div class="row">${btn('execute','Approve and run',id,'primary')+btn('reject','Reject',id)}</div>`:''}`)
  }
  async savePolicy(r,values){
    await this.api('rules/'+r.rule_id,'PUT',{enabled:r.enabled,response:r.response,...values})
    $('#inspect').close()
    this.toast('Rule settings saved')
    await this.open('rules')
  }
  async submit(form){
    if(form.id==='caseForm'){
      const c=this.current
      await this.api('incidents/'+c.id,'PATCH',{revision:c.revision,status:$('#caseStatus').value,note:$('#caseNote').value})
      this.toast('Investigation saved')
      return this.open('incidents',{number:c.id})
    }
    if(form.id==='lookup')return this.lookup($('#indicator').value)
    if(form.id==='editor'){
      const source=$('#yaml').value
      const id=await this.test()
      if(this.editing&&this.editing.rule_id!==id)throw Error('Keep the existing rule ID.')
      return this.savePolicy(this.editing||{rule_id:id,enabled:false,response:'off'},{source,create:!this.editing})
    }
    if(form.id==='ruleResponse'){
      const r=this.editing,action=$('#assignment').value
      if(!r.enabled)throw Error('Enable the rule before assigning a response.')
      const {mode}=await this.api('responses')
      if(mode==='Monitor'&&action!=='off')throw Error('Choose Assisted or Automatic in Response center first.')
      if(action!=='off'&&!await confirmAction(mode+' · '+r.title+' → '+labels[action]+
        (mode==='Automatic'?'. Matching events may trigger this action without further review.':'. Each request will wait for approval.'),'Assign action'))return
      return this.savePolicy(r,{response:action,expected_mode:mode})
    }
    if(form.dataset.provider)return this.saveKey(form.dataset.provider,new FormData(form).get('key'))
    if(form.id==='yaraForm')return this.saveKey('yara',$('#yaraText').value)
  }
  async saveKey(provider,value){
    await this.api('intel/settings/'+provider,'PUT',{value})
    this.toast('Settings saved')
    await this.open('settings')
  }
  async click(action,id){
    const rule=this.view==='rules'?this.data.find(r=>r.rule_id===id):null
    switch(action){
      case 'window':return behavioral.inspect(this,id)
      case 'windowEvents':return this.go('events',{start:Number(id),end:Number(id)+this.data.step-.000001})
      case 'reviewWindow':
        await this.api('behavior/'+id+'/review','POST')
        $('#inspect').close()
        return this.open('behavior')
      case 'resetModel':
        if(await confirmAction('Clear the behavioral baseline and flags? Raw events, rule alerts and incident history will be kept.','Reset baseline')){
          await this.api('behavior/reset','POST')
          return this.open('behavior')
        }
        return
      case 'revoke':
        if(await confirmAction('Sign out all your other Vigil sessions?','Sign out others')){
          const result=await this.api('sessions/revoke','POST')
          this.toast(result.removed+' other sessions revoked')
        }
        return
      case 'first': return this.open(this.view,{status:this.status})
      case 'older': return this.open(this.view,{before:this.data.items.at(-1).id,status:this.status})
      case 'refresh':return this.open(this.view,{before:this.before,status:this.status})
      case 'case':return this.showCase(id)
      case 'gotoCase':return this.go('incidents',{number:id})
      case 'tile':this.filter=this.filter===id?'':id;return this.drawRules()
      case 'new':return this.edit(null)
      case 'edit':return this.edit(rule)
      case 'clone':return this.edit(this.editing,true)
      case 'test':return this.test()
      case 'toggle':
        if(await confirmAction((rule.enabled?'Disable ':'Enable ')+rule.title+'? Pending matches and queued actions for this rule will be cleared.',rule.enabled?'Disable':'Enable'))
          return this.savePolicy(rule,{enabled:!rule.enabled,response:'off'})
        return
      case 'settings':return this.go('settings')
      case 'response':return this.go('response')
      case 'policies':return this.go('rules')
      case 'exceptions':
      case 'manage':return $('#manage').click()
      case 'lookup':return this.view==='intel'?this.lookup(id):this.go('intel',{indicator:id})
      case 'external':
        if(await confirmAction('Send '+this.value+' to '+id+' if there is no fresh cached result?','Check indicator'))
          return this.lookup(this.value,id)
        return
      case 'yara':return this.lookup(this.value,null,true)
      case 'resetYara':
      case 'clear':
        if(await confirmAction(action==='clear'?'Remove the '+id+' key?':'Replace local YARA rules with the default?','Confirm'))
          return this.saveKey(id||'yara','')
        return
      case 'mode':
        if(await confirmAction('Switch to '+id+'? This clears all assigned rule actions and cancels waiting requests.','Switch mode')){
          await this.api('responses/mode','PUT',{mode:id})
          return this.open('response')
        }
        return
      case 'request':{
        const operation=$('#action'+id).value
        if(!await confirmAction('Queue '+labels[operation]+' for alert #'+id+'? An administrator must review the target.','Queue request'))return
        await this.api('responses','POST',{alert_id:Number(id),operation})
        return this.go('response')
      }
      case 'approve':
      case 'job':return this.job(id)
      case 'reject':
      case 'execute':
      case 'undo':{
        const job=action==='execute'?this.jobRecord:this.data.items.find(j=>String(j.id)===id)
        const label={execute:'Approve and run',reject:'Reject',undo:'Reverse'}[action]
        if(!await confirmAction(label+' action #'+id+' · '+labels[job.operation]+'? '+JSON.stringify(job.target),label))return
        await this.api('responses/'+id+'/'+(action==='execute'?'approve':action),'POST')
        $('#inspect').close()
        return this.open('response')
      }
    }
  }
}
