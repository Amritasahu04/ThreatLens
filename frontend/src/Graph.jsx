import React, {useEffect,useRef,useState} from 'react';
import cytoscape from 'cytoscape';
const colors={target:'#34d399',endpoint:'#38bdf8',form:'#a78bfa',parameter:'#fbbf24',technology:'#2dd4bf',finding:'#fb7185'};
const short=(s,n=26)=>s.length>n?s.slice(0,n-1)+'…':s;
export default function Graph({graph}) {
  const host=useRef(null), cy=useRef(null);
  const [focus,setFocus]=useState(''), [findings,setFindings]=useState(false), [selected,setSelected]=useState(null);
  useEffect(()=>{setFocus('');setFindings(false);setSelected(null)},[graph]);
  const nodes=graph?.nodes||[], edges=graph?.edges||[];
  const endpoints=nodes.filter(n=>n.type==='endpoint');
  const byId=new Map(nodes.map(n=>[n.id,n]));
  const focused=byId.get(focus);
  useEffect(()=>{
    if(!graph||!host.current)return;
    const map=new Map(graph.nodes.map(n=>[n.id,n]));
    const ids=new Set();
    let visibleEdges=[];
    const active=map.get(focus);
    if(active?.type==='endpoint'){
      ids.add(focus);
      for(const e of graph.edges){
        if(e.source===focus&&['has_form','has_parameter','has_finding'].includes(e.type))ids.add(e.target);
        if(e.type==='links_to'&&(e.source===focus||e.target===focus)){ids.add(e.source);ids.add(e.target);}
      }
      for(const e of graph.edges){if(ids.has(e.source)&&map.get(e.source)?.type==='form'&&['has_parameter','submits_to'].includes(e.type))ids.add(e.target);}
      if(!findings)for(const id of ids){if(map.get(id)?.type==='finding')ids.delete(id);}
      visibleEdges=graph.edges.filter(e=>ids.has(e.source)&&ids.has(e.target)&&e.type!=='contains');
    }else{
      for(const n of graph.nodes)if(['target','endpoint','technology'].includes(n.type))ids.add(n.id);
      visibleEdges=graph.edges.filter(e=>ids.has(e.source)&&ids.has(e.target)&&['contains','uses_technology'].includes(e.type));
    }
    const visible=graph.nodes.filter(n=>ids.has(n.id));
    const rows=active?[['endpoint'],['form','technology'],['parameter'],['finding']]:[['target'],['endpoint'],['technology']];
    const positions=new Map();let y=0;
    for(const types of rows){const group=visible.filter(n=>types.includes(n.type)).sort((a,b)=>a.id===focus?-1:b.id===focus?1:a.label.localeCompare(b.label));for(let i=0;i<group.length;i+=5){const batch=group.slice(i,i+5);batch.forEach((n,j)=>positions.set(n.id,{x:(j-(batch.length-1)/2)*190,y}));y+=100;}}
    const elements=visible.map(n=>({data:{...n,color:colors[n.type],display:short((n.type==='endpoint'?(n.metadata?.method||'GET')+' ':'')+n.label),count:graph.edges.filter(e=>e.source===n.id&&e.type==='has_finding').length},position:positions.get(n.id)}));
    const instance=cytoscape({container:host.current,elements:[...elements,...visibleEdges.map(e=>({data:e}))],layout:{name:'preset',fit:true,padding:30},minZoom:.05,maxZoom:3,style:[
      {selector:'node',style:{shape:'round-rectangle',width:158,height:46,'background-color':'#142437','border-width':1,'border-color':'data(color)',label:'data(display)',color:'#e3edf7','font-size':12,'text-valign':'center','text-halign':'center','text-wrap':'ellipsis','text-max-width':148}},
      {selector:'node[type="target"]',style:{width:180,height:54,'background-color':'#153b36'}},
      {selector:'node[type="finding"]',style:{'background-color':'#392333'}},
      {selector:'edge',style:{width:1,'line-color':'#50657a','target-arrow-color':'#50657a','target-arrow-shape':'triangle','curve-style':'bezier','arrow-scale':.65}},
      {selector:':selected',style:{'border-width':3,'border-color':'#fff'}}]});
    cy.current=instance;instance.on('tap','node',e=>setSelected(map.get(e.target.id())));
    const observer=new ResizeObserver(()=>{instance.resize()});observer.observe(host.current);
    return()=>{observer.disconnect();instance.destroy();cy.current=null};
  },[graph,focus,findings]);
  if(!graph)return <p className="empty">No graph in this report. Run a new scan.</p>;
  const related=focused?edges.filter(e=>e.source===focus&&e.type==='has_finding').map(e=>byId.get(e.target)).filter(Boolean):[];
  return <><div className="toolbar"><label>Endpoint <select value={focus} onChange={e=>{setFocus(e.target.value);setSelected(null)}}><option value="">Application overview</option>{endpoints.map(n=><option key={n.id} value={n.id}>{n.metadata?.method||'GET'} {n.label}</option>)}</select></label><label className="check"><input type="checkbox" checked={findings} disabled={!focused} onChange={e=>setFindings(e.target.checked)}/>Show finding nodes</label><button onClick={()=>cy.current?.fit(undefined,30)}>Fit graph</button></div><p>{focused?'Focused endpoint: '+focused.label+' · '+related.length+' findings':'Overview: select an endpoint to inspect its forms, parameters and findings.'}</p><div className="legend">{Object.entries(colors).map(([t,c])=><span key={t}><i style={{background:c}}/>{t}</span>)}</div><div ref={host} className="graph" aria-label="Interactive attack surface graph"/>{selected&&<div className="panel"><h3>{selected.label}</h3><p>{selected.type} {selected.severity||''}</p>{selected.type==='endpoint'&&<button onClick={()=>{setFocus(selected.id);setSelected(null)}}>Explore endpoint</button>}<pre>{JSON.stringify(selected.metadata,null,2)}</pre></div>}{focused&&<div className="panel"><h3>Endpoint findings ({related.length})</h3>{related.map(n=><button className="history" key={n.id} onClick={()=>setSelected(n)}>{n.severity} · {n.label}</button>)}</div>}<details className="panel"><summary>Accessible node inventory ({nodes.length})</summary><div className="node-list">{nodes.map(n=><button key={n.id} onClick={()=>setSelected(n)}>{n.type} · {n.label}</button>)}</div></details></>;
}
