export const $ = selector => document.querySelector(selector)
export const all = selector => document.querySelectorAll(selector)
export const esc = value => String(value ?? '—').replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';')
export const clock = ts => new Date(ts*1000).toLocaleTimeString([], {hour12:false})
export const dateTime = ts => new Date(ts*1000).toLocaleString()
export const number = value => value == null ? '—' : value.toLocaleString()
export const levels = ['critical','high','medium','low']
export const tag = level => '<span class="tag '+esc(level)+'">'+esc(level)+'</span>'
export const keyOf = process => process.pid+'@'+process.started
export const loading = '<div class="skeleton" role="status" aria-label="Loading"></div>'
export const blank = (title, detail='') => '<div class="empty"><strong>'+esc(title)+'</strong><p>'+esc(detail)+'</p></div>'

const paths = {
  behavior:'M3 4v16h18M6 15l4-5 4 3 6-8M16 5h4v4',
  incidents:'M4 6h16v15H4zM9 6V3h6v3M4 11h16M10 10v3h4v-3',
  intel:'M12 2a10 10 0 1 0 10 10M12 7a5 5 0 1 0 5 5M12 12l9-9m-4 0h4v4',
  response:'M12 2 3 6v6q0 6 9 10 9-4 9-10V6ZM13 6l-4 6h6l-4 5',
  overview:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  events:'M2 12h5l3-9 4 18 3-9h5',
  processes:'M3 3h7v6H3zM14 10h7v5h-7zM14 18h7v4h-7zM6 9v11h8M6 12h8',
  network:'M9 2h6v6H9zM2 16h6v6H2zM16 16h6v6h-6zM12 8v4M5 16v-4h14v4',
  changes:'M3 6a2 2 0 0 1 2-2h5l3 3h6a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2zM3 10h18',
  alerts:'M12 3 2 20h20ZM12 9v4m0 3v.4',
  rules:'M10 3h10v18H4V3zM8 8h8m-8 4h8m-8 4h5',
  health:'M12 2 3 6v6q0 6 9 10 9-4 9-10V6ZM8 12l3 3 5-6',
  audit:'M3 4v5h5M3.5 9a9 9 0 1 1 0 7M12 7v5l3 2',
  monitor:'M2 4h20v13H2zM12 17v4M7 21h10',
  moon:'M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10Z',
  sun:'M16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5',
  settings:'M3 6h4m4 0h10M3 12h11m4 0h3M3 18h4m4 0h10M7 4h4v4H7zM14 10h4v4h-4zM7 16h4v4H7z',
  logout:'M10 3H4v18h6M9 12h12m-5-5 5 5-5 5',
  demo:'M8 4v16l12-8z',
  arrow:'M5 12h14m-6-6 6 6-6 6',
  right:'M9 6l6 6-6 6',
  down:'M6 9l6 6 6-6',
  menu:'M3 5h18M3 12h18M3 19h18',
  search:'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6',
  pause:'M8 5v14M16 5v14',
  refresh:'M20 4v6h-6M20 10a8 8 0 1 0 0 5',
  info:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 11v5M12 8v.2',
  globe:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2c-6 5-6 15 0 20 6-5 6-15 0-20Z',
  cpu:'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3M19 9h3m-3 6h3',
  memory:'M2 6h20v12H2zM6 10v4m4-4v4m4-4v4m4-4v4',
  disk:'M3 14l3-10h12l3 10v6H3zM3 14h18m-4 3h.3'
}
export function icon(name, size=18){
  return '<svg class="icon" width="'+size+'" height="'+size+'" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" fill="none" aria-hidden="true"><path d="'+paths[name]+'"/></svg>'
}
export function options(select, values, title){
  select.replaceChildren(new Option(title,''), ...values.map(v=>new Option(v[0].toUpperCase()+v.slice(1),v)))
}
export function navigateButton(view, content){
  return '<button data-go="'+view+'" class="plain row">'+content+icon('arrow',15)+'</button>'
}
