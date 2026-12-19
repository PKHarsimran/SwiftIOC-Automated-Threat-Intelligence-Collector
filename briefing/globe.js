'use strict';

// Unit vectors describe a network layout, never geographic coordinates.
const tau = 2*Math.PI;
function spherical(lon,lat) {
  return [Math.sin(lon)*Math.cos(lat),Math.sin(lat),Math.cos(lon)*Math.cos(lat)];
}
function orbitScene(groups) {
  const slots = [[0,-.44],[-.68,.34],[.68,.34],[Math.PI,-.44],[2.42,.34],[-2.42,.34]];
  const hubs = [], nodes = new Map(), arcs = [];
  groups.slice(0,slots.length).forEach((group,i)=>{
    const [lon,lat] = slots[i];
    const point = spherical(lon,lat);
    const hub = {...group,point,hub:true};
    hubs.push(hub);
    group.rows.forEach((row,j)=>{
      if (!nodes.has(row.key)) {
        const angle = j*tau/4+.7;
        const p = spherical(lon+.42*Math.cos(angle),lat+.36*Math.sin(angle));
        nodes.set(row.key,{point:p,row,group});
      }
      const target = nodes.get(row.key);
      target.short = group.short(row);
      // Interpolate above the sphere, including near-opposite endpoints.
      const end = target.point;
      const path = Array.from({length:33},(_,k)=>{
        const t = k/32;
        const v = point.map((x,d)=>x*(1-t)+end[d]*t);
        const scale = (1+.17*Math.sin(Math.PI*t))/Math.max(.001,Math.hypot(...v));
        return v.map(x=>x*scale);
      });
      arcs.push({hub,target,path});
    });
  });
  return {hubs,nodes:[...nodes.values()],arcs};
}

function createWorld(canvas,onPick,tools) {
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;
  let yaw=0, tilt=0, zoom=1, frame=0, scene=orbitScene([]), active='', targets=[];
  const grid = [], rings = [];
  for (let i=0;i<24;i++) grid.push(Array.from({length:49},(_,j)=>spherical(i*tau/24,(j-24)*Math.PI/48)));
  for (let i=-5;i<=5;i++) grid.push(Array.from({length:97},(_,j)=>spherical(j*tau/96,i*Math.PI/12)));
  for (const sign of [-1,1]) rings.push(Array.from({length:161},(_,i)=>{
    const x = 1.52*Math.cos(i*tau/160);
    return [x,.34*x*sign+.28*Math.sin(i*tau/160),1.38*Math.sin(i*tau/160)];
  }));
  const dots = Array.from({length:1800},(_,i)=>spherical(i*2.399963,Math.asin((i+.5)/900-1)));
  const clamp = (n,lo,hi)=>Math.max(lo,Math.min(hi,n));
  function schedule() {
    if (!frame) frame=requestAnimationFrame(paint);
  }
  function paint() {
    frame=0;
    const w=canvas.clientWidth,h=canvas.clientHeight,dpr=Math.min(2,window.devicePixelRatio||1);
    if (!w || !h) return;
    if (canvas.width!==Math.round(w*dpr) || canvas.height!==Math.round(h*dpr)) {
      canvas.width=Math.round(w*dpr);
      canvas.height=Math.round(h*dpr);
    }
    ctx.setTransform(dpr,0,0,dpr,0,0);
    ctx.clearRect(0,0,w,h);
    const cx=w/2,cy=h/2,r=Math.min(w*(tools ? .44 : .32),h*.45)*zoom;
    const a=Math.cos(yaw),b=Math.sin(yaw),c=Math.cos(tilt),d=Math.sin(tilt);
    function project([x,y,z]) {
      const depth=z*a-x*b;
      return {x:cx+r*(x*a+z*b),y:cy+r*(y*c+depth*d),z:depth*c-y*d};
    }
    function visible(p) {
      return p.z>=0 || (p.x-cx)**2+(p.y-cy)**2>r*r;
    }
    function dot(x,y,radius,color) {
      ctx.beginPath();
      ctx.arc(x,y,radius,0,tau);
      ctx.fillStyle=color;
      ctx.fill();
    }
    function line(points,color,width,surface=false) {
      ctx.beginPath();
      let connected=false;
      for (const v of points) {
        const p=project(v);
        if (surface ? p.z<0 : !visible(p)) { connected=false; continue; }
        if (connected) ctx.lineTo(p.x,p.y);
        else ctx.moveTo(p.x,p.y);
        connected=true;
      }
      ctx.strokeStyle=color;
      ctx.lineWidth=width;
      ctx.stroke();
    }
    const glow=ctx.createRadialGradient(cx,cy,0,cx,cy,r*1.18);
    glow.addColorStop(0,'#102746');
    glow.addColorStop(.78,'#123251');
    glow.addColorStop(.85,'#4bbff047');
    glow.addColorStop(1,'#317dc000');
    dot(cx,cy,r*1.18,glow);
    const ocean=ctx.createRadialGradient(cx-r*.42,cy-r*.48,0,cx,cy,r);
    ocean.addColorStop(0,'#166176');
    ocean.addColorStop(.76,'#14234a');
    ocean.addColorStop(.97,'#263964');
    ocean.addColorStop(1,'#71c6eb');
    dot(cx,cy,r,ocean);
    for (const path of grid) line(path,'#93e2ff40',.8,true);
    ctx.fillStyle='#95edff66';
    for (const v of dots) {
      const p=project(v);
      if (p.z>0) ctx.fillRect(p.x,p.y,1.4,1.4);
    }
    if (!tools) {
      for (const ring of rings) line(ring,'#91e5f7aa',1.2);
      for (const [i,j] of [[0,9],[1,52],[1,11],[0,68]]) {
        const p=project(rings[i][j]);
        if (visible(p)) {
          dot(p.x,p.y,11,'#84ffea30');
          dot(p.x,p.y,4,'#bdfff6');
        }
      }
      return;
    }
    for (const edge of scene.arcs) {
      const selected=edge.target.row.key===active;
      line(edge.path,selected?'#fff':edge.hub.color,selected?2.8:1.6);
    }
    const labels=[];
    targets=[...scene.hubs,...scene.nodes].map(node=>({...project(node.point),node})).filter(p=>p.z>=0);
    for (const p of targets) {
      const node=p.node;
      const selected=node.row?.key===active;
      const color=node.color||'#7bfadd';
      const size=node.hub?8:selected?7:4.5;
      dot(p.x,p.y,size+7,color+'32');
      dot(p.x,p.y,size+1,'#09152d');
      dot(p.x,p.y,size,color);
      if (selected) dot(p.x,p.y,3,'#fff');

      if (!node.hub && !selected) continue;
      const text=node.hub?node.label:node.short;
      ctx.font='bold '+(w<420?11:13)+'px system-ui';
      const width=Math.ceil(ctx.measureText(text).width)+16;
      const left=clamp(p.x-width/2,2,w-width-2);
      const positions=[p.y-39,p.y+14,p.y-69,p.y+44];
      if (node.hub) positions.splice(2,0,p.y-12);
      for (const y of positions) {
        if (left>p.x+12 || left+width<p.x-12 || y<0 || y+25>h ||
          targets.some(q=>q!==p && q.x>left-8 && q.x<left+width+8 && q.y>y-8 && q.y<y+33) ||
          labels.some(q=>left<q.left+q.width+3 && left+width+3>q.left && y<q.y+27 && y+27>q.y)) continue;
        const box={left,width,y,node};
        labels.push(box);
        ctx.fillStyle='#091529f2';
        ctx.beginPath();
        ctx.roundRect(left,y,width,25,7);
        ctx.fill();
        ctx.strokeStyle=color;
        ctx.lineWidth=1;
        ctx.stroke();
        ctx.fillStyle=color;
        ctx.fillText(text,left+8,y+17);
        break;
      }
    }
    targets.push(...labels);
  }
  function zoomTo(value) {
    zoom=clamp(value,.7,3);
    if (tools) tools.scale.textContent=Math.round(zoom*100)+'%';
    schedule();
  }
  function rotate(dx,dy) {
    yaw=(yaw+dx)%tau;
    tilt=clamp(tilt+dy,-Math.PI/2,Math.PI/2);
    schedule();
  }
  function reset() {yaw=tilt=0;zoomTo(1);}
  if (tools) {
    tools.minus.onclick=()=>zoomTo(zoom/1.25);
    tools.plus.onclick=()=>zoomTo(zoom*1.25);
    tools.reset.onclick=reset;
  }
  canvas.onkeydown=e=>{
    const keys={ArrowLeft:()=>rotate(-.2,0),ArrowRight:()=>rotate(.2,0),ArrowUp:()=>rotate(0,-.2),
      ArrowDown:()=>rotate(0,.2),Home:reset,'+':()=>zoomTo(zoom*1.25),'=':()=>zoomTo(zoom*1.25),'-':()=>zoomTo(zoom/1.25)};
    if (Object.hasOwn(keys,e.key)) {e.preventDefault();keys[e.key]();}
  };
  canvas.addEventListener('wheel',e=>{
    if (e.ctrlKey || (!tools && document.activeElement!==canvas) ||
        (zoom===3 && e.deltaY<0) || (zoom===.7 && e.deltaY>0)) return;
    e.preventDefault();
    zoomTo(zoom*Math.exp(-clamp(e.deltaY,-160,160)*.002));
  },{passive:false});
  const pointers=new Map();
  const gap=()=>{
    const [a,b]=pointers.values();
    return Math.max(1,Math.hypot(a.clientX-b.clientX,a.clientY-b.clientY));
  };
  let dragged=false;
  canvas.onpointerdown=e=>{
    if (e.button!==0) return;
    canvas.setPointerCapture(e.pointerId);
    pointers.set(e.pointerId,e);
    dragged=pointers.size>1;
  };
  canvas.onpointermove=e=>{
    const last=pointers.get(e.pointerId);
    if (!last) return;
    if (pointers.size>1) {
      const old=gap();
      pointers.set(e.pointerId,e);
      zoomTo(zoom*gap()/old);
      return;
    }
    const dx=e.clientX-last.clientX,dy=e.clientY-last.clientY;
    if (!dragged && Math.hypot(dx,dy)<5) return;
    dragged=true;
    pointers.set(e.pointerId,e);
    const scale=3.3/(zoom*Math.min(canvas.clientWidth,canvas.clientHeight));
    rotate(dx*scale,dy*scale);
  };
  canvas.onlostpointercapture=canvas.onpointercancel=e=>pointers.delete(e.pointerId);
  canvas.onpointerup=e=>{
    if (!pointers.delete(e.pointerId) || dragged || !onPick) return;
    const box=canvas.getBoundingClientRect(), x=e.clientX-box.left,y=e.clientY-box.top;
    let nearest,dist=22;
    for (const t of targets) {
      if (t.width && x>=t.left && x<=t.left+t.width && y>=t.y && y<=t.y+25) {
        nearest=t.node;break;
      }
      const delta=Math.hypot(x-t.x,y-t.y);
      if (delta<dist) {nearest=t.node;dist=delta;}
    }
    if (nearest) onPick(nearest);
  };
  new ResizeObserver(schedule).observe(canvas);
  if (canvas.clientWidth) paint();
  return (groups,key,recenter)=>{
    scene=orbitScene(groups);
    active=key;
    if (recenter) reset();
    schedule();
  };
}
if (typeof document==='undefined') module.exports={orbitScene};
else {
  const preview=document.getElementById('previewSphere');
  if (preview) createWorld(preview);
}
