import { esc, icon, keyOf, blank } from './common.js'

// Only link a child to the observed generation of its parent.
export function processTree(rows, match, searching, collapsed){
  const byKey=new Map(rows.map(r=>[keyOf(r),r]))
  const parents=new Map(), children=new Map()
  const sorted=rows.slice().sort((a,b)=>(a.name||'').localeCompare(b.name||'')||a.pid-b.pid)
  for(const r of sorted){
    const parent=r.parent_started && byKey.get(r.ppid+'@'+r.parent_started)
    if(!parent || parent===r || parent.started>r.started)continue
    let p=parent
    while(p && p!==r)p=parents.get(p)
    if(p)continue
    parents.set(r,parent)
    if(!children.has(parent))children.set(parent,[])
    children.get(parent).push(r)
  }
  const visible=new Set()
  if(searching){
    for(let r of rows.filter(match)){
      while(r && !visible.has(r)){
        visible.add(r)
        r=parents.get(r)
      }
    }
  }
  const output=[]
  function visit(r,depth){
    if(searching&&!visible.has(r))return
    const kids=children.get(r)||[]
    const open=!collapsed.has(keyOf(r))
    const expandable=kids.some(child=>!searching||visible.has(child))
    const toggle=expandable?`<button class="plain branch" aria-label="${open?'Collapse':'Expand'} children" aria-expanded="${open}" data-branch="${keyOf(r)}">${icon(open?'down':'right',15)}</button>`:'<span class="leaf"></span>'
    const name=`<span class="tree row" style="padding-left:${Math.min(depth,24)*18}px">${toggle}${icon('monitor',15)}${esc(r.name)}</span>`
    output.push({r,name})
    if(open)for(const child of kids)visit(child,depth+1)
  }
  for(const r of sorted)if(!parents.has(r))visit(r,0)
  return output
}

export const endpoints={
  process: r=>keyOf(r),
  remote: r=>r.remote
}
export function matchesNode(row,focus){
  return !focus || endpoints[focus.side](row)===focus.key
}
export function nodeName(r,side){
  return side==='process'?(r.name||'Unknown')+' · '+(r.pid??'—'):r.remote
}

export function graph(box,rows,onSelect){
  const pairs=new Map()
  for(const r of rows){
    if(!r.remote)continue
    const id=keyOf(r)+'|'+r.remote
    if(!pairs.has(id))pairs.set(id,{r,count:0})
    pairs.get(id).count++
  }
  const top=[...pairs.values()].sort((a,b)=>b.count-a.count).slice(0,6)
  const heading=`<div class="paneltop row between"><h2>Connection map</h2>
    <small>${top.length} of ${pairs.size} links · Select a node to filter</small></div>`
  if(!top.length){
    box.innerHTML=heading+blank('No remote connections','Listening sockets and unconnected UDP sockets appear only in the table.')
    return
  }
  const sides=['process','remote']
  const nodes=sides.map(side=>new Map(top.map(({r})=>[endpoints[side](r),r])))
  const height=56*Math.max(...nodes.map(m=>m.size))
  const position=(idx,r)=>{
    const key=endpoints[sides[idx]](r)
    return height*([...nodes[idx].keys()].indexOf(key)+.5)/nodes[idx].size
  }
  const paths=top.map(({r,count})=>{
    const a=position(0,r), b=position(1,r)
    return `<path d="M0 ${a}C55 ${a} 45 ${b} 100 ${b}" stroke-width="${1.4+Math.min(count,5)*.35}" vector-effect="non-scaling-stroke"/>`
  }).join('')
  const buttons=sides.map((side,i)=>[...nodes[i].values()].map((r,n)=>{
    const label=nodeName(r,side)
    const detail=i?(r.dns_candidates?.[0]||r.scope)+' · '+(r.country||'Geo unknown')+' · '+(r.reputation||'Unrated'):'PID '+(r.pid??'unknown')
    return `<button class="node n${i}" style="top:${position(i,r)}px" data-node="${side}" data-index="${n}" title="${esc(label+' · '+detail)}">
      ${icon(i?'globe':'monitor',17)}<span><b>${esc(i?label:r.name||'Unknown process')}</b><small>${esc(detail)}</small></span></button>`
  }).join('')).join('')
  box.innerHTML=heading+`<div class="graph" style="height:${height}px"><svg viewBox="0 0 100 ${height}" preserveAspectRatio="none" aria-hidden="true">${paths}</svg>${buttons}</div>`
  box.onclick=e=>{
    const button=e.target.closest('[data-node]')
    if(!button)return
    const {node,index}=button.dataset
    onSelect([...nodes[sides.indexOf(node)].values()][index],node)
  }
}
