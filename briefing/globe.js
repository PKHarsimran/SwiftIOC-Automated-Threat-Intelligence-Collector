'use strict';

// Unit vectors describe a network layout, never geographic coordinates.
const tau = 2*Math.PI;
function spherical(lon,lat) {
  return [Math.sin(lon)*Math.cos(lat),Math.sin(lat),Math.cos(lon)*Math.cos(lat)];
}
// Convert the local Natural Earth tiles once. Canvas Y increases southward.
const continents=typeof swiftLand==='undefined' ? [] : swiftLand.map(ring=>{
  const points=[];
  for (let i=0;i<ring.length;i+=2)
    points.push(spherical((ring[i]-1500)*tau/36000,-ring[i+1]*tau/36000));
  return points;
});

// Equal angular steps keep long routes moving smoothly even across opposite sides.
function route(start,end) {
  const cosine=Math.max(-1,Math.min(1,start.reduce((sum,v,i)=>sum+v*end[i],0)));
  const angle=Math.acos(cosine);
  let tangent=end.map((v,i)=>v-cosine*start[i]);
  if (Math.hypot(...tangent)<1e-8) {
    const [x,y,z]=start;
    tangent=Math.abs(y)<.9 ? [z,0,-x] : [0,z,-y];
  }
  const length=Math.hypot(...tangent);
  const lift=Math.min(.18,.24*angle);
  const steps=Math.max(32,Math.ceil(angle*24));
  const path=Array.from({length:steps+1},(_,k)=>{
    const t=k/steps, radius=1+lift*Math.sin(Math.PI*t);
    return start.map((v,i)=>radius*(v*Math.cos(angle*t)+tangent[i]*Math.sin(angle*t)/length));
  });
  path[steps]=end;
  return path;
}

function geoAngles({lon,lat}) {
  return [(lon-15)*tau/360,-lat*tau/360];
}
// Aim the combined view at the hemisphere containing the most sampled IPs.
function mapCenter(places) {
  const vectors=places.map(place=>spherical(...geoAngles(place)));
  const sum=[0,1,2].map(i=>vectors.reduce((n,v)=>n+v[i],0));
  const length=Math.hypot(...sum);
  const candidates=length>.001?[sum.map(x=>x/length),...vectors]:vectors;
  const score=v=>vectors.reduce((n,[x,y,z])=>{
    const depth=x*v[0]+y*v[1]+z*v[2];
    return n+(depth>.08?20:0)+Math.max(0,depth);
  },0);
  const [x,y,z]=candidates.sort((a,b)=>score(b)-score(a))[0];
  return {lon:15+Math.atan2(x,z)*360/tau,lat:-Math.asin(Math.max(-1,Math.min(1,y)))*360/tau};
}

// Report diamonds sit around the map center. IP pins keep their real coordinates.
function reportPoint(lon,lat,angle) {
  const u=.78*Math.cos(angle),v=.78*Math.sin(angle),z=Math.sqrt(1-.78**2);
  const depth=z*Math.cos(lat)-v*Math.sin(lat);
  return [u*Math.cos(lon)+depth*Math.sin(lon),v*Math.cos(lat)+z*Math.sin(lat),
    depth*Math.cos(lon)-u*Math.sin(lon)];
}
// Give each report its own sector. Move the diamond away from nearby
// addresses once per scene, so it stays attached as the globe rotates.
function reportLayout(groups) {
  const pins=groups.flatMap(g=>g.mapRows.filter(r=>r.place).map(r=>spherical(...geoAngles(r.place))));
  return groups.map(({origin},i)=>{
    const [lon,lat]=geoAngles(origin);
    let best,clearance=-1;
    for (const shift of [0,.08,-.08,.16,-.16,.24,-.24,.32,-.32]) {
      const point=reportPoint(lon,lat,tau*(i+shift)/groups.length+.72);
      const gap=Math.min(.44,...pins.map(p=>Math.hypot(...p.map((v,j)=>v-point[j]))));
      if (gap>clearance) { best=point; clearance=gap; }
      if (gap===.44) break;
    }
    return best;
  });
}
function orbitScene(groups,view=null,previous=null) {
  const slots = groups[0]?.mapRows ?
    [[0,-.26],[-.78,.31],[.78,.31],[-1.04,-.66],[1.04,-.66],[0,.99],
      [3.04,.18],[-2.27,-.35],[2.27,-.35],[2.07,.78],[-2.07,.78],[3.04,-1.07]] :
    [[0,-.44],[-.68,.34],[.68,.34],[Math.PI,-.44],[2.42,.34],[-2.42,.34]];
  // Keep shared reports anchored to the rotating surface. Only incoming
  // reports choose a free slot, even when the ranking wraps back to zero.
  const oldNodes=new Map(previous?.nodes.map(node=>[node.row.key,node]));
  const oldHubs=new Map(previous?.hubs.map(hub=>[hub.id,hub]));
  const ids=groups.map(group=>JSON.stringify([group.storyIndex,group.part?.key ?? group.index]));
  const reserved=new Set(ids.map(id=>oldHubs.get(id)?.slot));
  const free=slots.map((_,i)=>i).filter(i=>!reserved.has(i));
  if (view) {
    const {yaw,tilt}=view;
    const depth=([lon,lat])=>Math.cos(lon+yaw)*Math.cos(lat)*Math.cos(tilt)-Math.sin(lat)*Math.sin(tilt);
    free.sort((a,b)=>depth(slots[b])-depth(slots[a]));
  }
  const layout=groups[0]?.geo && groups.length>1 ? reportLayout(groups) : null;
  const occupied=new Set([...oldNodes.values()].map(n=>n.point.join()));
  const hubs = [], nodes = new Map(), arcs = [];
  groups.slice(0,slots.length).forEach((group,i)=>{
    const id=ids[i], prior=oldHubs.get(id);
    const slot=prior?.slot ?? free.shift();
    const [lon,lat] = group.geo ? geoAngles(group.origin) : slots[slot];
    const point = !group.geo ? spherical(lon,lat) : layout ? layout[i] :
      spherical(lon+.58,lat*.64+(lat>0?-.26:.26));
    const hub = {...group,id,slot,point,hub:true,incoming:!!previous && !prior,color:prior?.color ?? group.color};
    hubs.push(hub);
    const plotted=group.mapRows || group.rows;
    plotted.forEach((row,j)=>{
      if (group.geo) {
        if (row.place && !nodes.has(row.key)) nodes.set(row.key,{point:spherical(...geoAngles(row.place)),row,group:hub,short:row.place.label});
        return;
      }
      if (!nodes.has(row.key)) {
        const angle=j<4?j*tau/4+.7:(j-4)*tau/8+(j>=12 ? .6 : .26);
        const distance=j>=12 ? .81 : j>=4 ? .61 : .35;
        let p=j>=4 && groups.length<=5 ?
          spherical(lon+(j-3)*2.399963,Math.asin(2*(j-3.5)/(plotted.length-4)-1)) :
          spherical(lon+distance*Math.cos(angle)/Math.max(.66,Math.cos(lat)),lat+distance*Math.sin(angle));
        const old=oldNodes.get(row.key);
        if (old) p=old.point;
        else {
          let radius=.24;
          while (occupied.has(p.join())) {
            p=spherical(lon+radius*Math.cos(angle),lat+radius*Math.sin(angle));
            radius+=.04;
          }
        }
        occupied.add(p.join());
        nodes.set(row.key,{point:p,row,group:hub,incoming:!!previous && !old});
      }
      nodes.get(row.key).short = group.short(row);
    });
  });
  // Include exact matches even when another report supplied the displayed point.
  for (const hub of hubs) {
    const point=hub.point;
    hub.phases=new Map();
    const keys=new Set((hub.mapRows || hub.rows).map(row=>row.key));
    for (const key of nodes.keys()) if (hub.members?.has(key)) keys.add(key);
    for (const key of keys) {
      const target=nodes.get(key);
      if (!target) continue;
      const path=route(point,target.point);
      const priorPhase=oldHubs.get(hub.id)?.phases.get(key);
      const phase=priorPhase ?? (hub.slot*.381966+hub.phases.size*.236068)%1;
      hub.phases.set(key,phase);
      arcs.push({hub,target,path,phase,incoming:!!previous && priorPhase===undefined,fresh:!!hub.fresh?.has(key)});
    }
  }
  return {hubs,nodes:[...nodes.values()],arcs};
}

// Distances on the unit sphere stay stable during rotation, including at
// the date line. Each pair in a cluster must fit, avoiding long chains.
function clusterMap(scene,radius,spacing) {
  const buckets=[];
  for (const node of scene.nodes) {
    const bucket=buckets.find(list=>list.every(other=>
      Math.hypot(...node.point.map((v,i)=>v-other.point[i]))*radius<=spacing));
    if (bucket) bucket.push(node);
    else buckets.push([node]);
  }
  const nodes=[],arcs=[];
  for (const members of buckets) {
    const links=scene.arcs.filter(edge=>members.includes(edge.target));
    if (members.length===1) {
      nodes.push(members[0]);
      arcs.push(...links);
      continue;
    }
    const sum=[0,1,2].map(i=>members.reduce((n,m)=>n+m.point[i],0));
    const length=Math.hypot(...sum);
    const point=sum.map(v=>v/length);
    const hubs=[...new Set(links.map(edge=>edge.hub))];
    const cluster={members,hubs,point,cluster:true};
    nodes.push(cluster);
    // Bundle only the visible paths. Original links still control selection.
    for (const hub of hubs) {
      const originals=links.filter(edge=>edge.hub===hub);
      arcs.push({hub,target:cluster,path:route(hub.point,point),phase:originals[0].phase,originals});
    }
  }
  return {nodes,arcs};
}

function closestArc(segments,x,y,radius) {
  let best, distance=radius*radius;
  for (const {a,b,edge} of segments) {
    const dx=b.x-a.x,dy=b.y-a.y;
    const u=Math.max(0,Math.min(1,((x-a.x)*dx+(y-a.y)*dy)/(dx*dx+dy*dy || 1)));
    const d=(x-a.x-u*dx)**2+(y-a.y-u*dy)**2;
    if (d<distance) { best=edge; distance=d; }
  }
  return best;
}

function orbitFocus(scene,selection) {
  if (!selection) return null;
  if (selection.cluster) {
    const points=new Set(selection.members), links=new Set();
    for (const edge of scene.arcs) if (points.has(edge.target)) {
      links.add(edge);
      points.add(edge.hub);
    }
    return {root:selection,points,links,more:0};
  }
  const root=selection.hub ? scene.hubs.find(h=>h.index===selection.index) :
    scene.nodes.find(n=>n.row.key===selection.row.key);
  if (!root) return null;
  const links=new Set(), points=new Set([root]);
  for (const edge of scene.arcs) {
    if (edge.hub!==root && edge.target!==root) continue;
    links.add(edge);
    points.add(edge.hub);
    points.add(edge.target);
  }
  const more=Math.max(0,(selection.total ?? links.size)-links.size);
  return {root,links,points,more};
}

// Keep both rotation and pulse speed independent of display refresh rate.
function motionClock() {
  let last=null, next=0;
  return {
    reset() { last=null; next=0; },
    advance(now) {
      if (now<next-1) return 0;
      const delta=last===null ? 0 : Math.min(80,now-last);
      const interval=1000/60;
      next=(last===null || now-next>=interval ? now : next)+interval;
      last=now;
      return delta;
    }
  };
}

// Count only time actually spent viewing the globe. Tab suspension
// and a long frame must never cause the tour to skip discoveries.
const storyDuration=8000, spinRate=tau/90000;
function discoveryClock(duration=storyDuration) {
  let time=0,interval=duration;
  return {
    reset(next=duration) { time=0; interval=next; },
    get progress() { return time/interval; },
    advance(delta) {
      time+=delta;
      if (time<interval) return false;
      time=0;
      interval=duration;
      return true;
    }
  };
}

// Allow extra time to turn toward the far side before magnifying the pins.
// All phases use the visible tour clock, including after a tab suspension.
function clusterFlight(yaw,tilt,zoom,place,spread) {
  const [lon,lat]=geoAngles(place);
  const distance=Math.atan2(Math.sin(-lon-yaw),Math.cos(-lon-yaw));
  const travel=distance<-.24?distance+tau:Math.max(0,distance);
  const turn=950+travel*820;
  const peak=Math.min(3.4,Math.max(1.8,.47/Math.max(.12,spread)));
  return {yaw,tilt,zoom,travel,pitch:-lat-tilt,turn,peak,duration:turn+8000};
}
function flightFrame(f,time) {
  const ease=n=>(1-Math.cos(Math.PI*Math.max(0,Math.min(1,n))))/2;
  const facing=ease(time/f.turn);
  const into=ease((time-f.turn)/1700);
  const out=ease((time-f.duration+1800)/1800);
  const base=f.zoom+(1-f.zoom)*facing;
  return {
    yaw:f.yaw+f.travel*facing+time*spinRate*.22,
    tilt:f.tilt+f.pitch*facing,
    zoom:base+(f.peak-1)*into*(1-out)
  };
}

function createWorld(canvas,onPick,tools) {
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;
  let yaw=0, tilt=0, zoom=1, frame=0, scene=orbitScene([]), active=null, targets=[], groupsShown=null;
  let segments=[],hovered=null, cursor=null;
  let clustered=null, clusterScale=0;
  const tip=document.createElement('div');
  tip.className='orbitTooltip';
  tip.hidden=true;
  if (tools?.preview) canvas.after(tip);
  function unhover() {
    cursor=null;
    clearPreview();
  }
  function clearPreview() {
    if (!hovered) return;
    hovered=null;
    tip.hidden=true;
    canvas.style.cursor='';
    schedule();
  }
  const grid = [], rings = [];
  for (let i=0;i<24;i++) grid.push(Array.from({length:49},(_,j)=>spherical(i*tau/24,(j-24)*Math.PI/48)));
  for (let i=-5;i<=5;i++) grid.push(Array.from({length:97},(_,j)=>spherical(j*tau/96,i*Math.PI/12)));
  for (const sign of [-1,1]) rings.push(Array.from({length:161},(_,i)=>{
    const x = 1.52*Math.cos(i*tau/160);
    return [x,.34*x*sign+.28*Math.sin(i*tau/160),1.38*Math.sin(i*tau/160)];
  }));

  const clamp = (n,lo,hi)=>Math.max(lo,Math.min(hi,n));
  const control=canvas.parentElement.querySelector('.motionControl');
  const reduced=matchMedia('(prefers-reduced-motion: reduce)');
  const clock=motionClock(), tour=discoveryClock();
  const region=canvas.closest('#reportGlobe') || canvas.parentElement;
  const meter=region.querySelector('.tourMeter');
  let touring=false, userPaused=false, glide=null, flight=null, spotlight=false;
  const story=region.querySelector('#zoomStory');
  function endFlight() {
    flight=null;
    story?.classList.remove('visible');
  }
  function updateTour() {
    if (!meter) return;
    meter.hidden=!touring;
    meter.firstElementChild.style.transform='scaleX('+tour.progress+')';
    region.querySelector('#tourCaption').setAttribute('aria-live',touring && running?'off':'polite');
    region.querySelector('.orbitHeading').setAttribute('aria-live',touring && running?'off':'polite');
    region.querySelector('#orbitRange').setAttribute('aria-live',touring && running?'off':'polite');
    const action=running?'Pause':'Play';
    control.title=action+(tools?.mapTour?.()?' IP map tour':touring?' discovery tour':' globe animation');
    control.setAttribute('aria-label',control.title);
  }
  let running=!reduced.matches, inView=false, dirty=true, elapsed=0, sceneStart=0, tween=null;
  function schedule() {
    dirty=true;
    request();
  }
  function request() {
    if (!frame && inView && !document.hidden && (dirty || running))
      frame=requestAnimationFrame(tick);
  }
  function tick(now) {
    frame=0;
    if (!inView || document.hidden) return;
    // Cap idle animation at 60 fps. Direct manipulation uses the display rate.
    const delta=running ? clock.advance(now) : 0;
    if (delta && touring && !tools.waiting?.() && !document.querySelector('dialog[open]')) {
      const next=tour.advance(delta);
      if (flight) {
        const time=flight.duration*(next?1:tour.progress);
        const state=flightFrame(flight,time);
        story?.classList.toggle('visible',time>=flight.turn+550 && time<flight.duration-1400);
        yaw=state.yaw;
        tilt=state.tilt;
        zoom=state.zoom;
        const percent=Math.round(zoom*100)+'%';
        if (tools.scale.textContent!==percent) tools.scale.textContent=percent;
        if (next) endFlight();
      }
      if (next) tools.advance();
      if (meter) meter.firstElementChild.style.transform='scaleX('+tour.progress+')';
    }
    if (tween) {
      const t=reduced.matches?1:clamp((now-tween.start)/280,0,1);
      const ease=1-(1-t)**3;
      zoom=tween.zoom+(tween.target-tween.zoom)*ease;
      if (tween.reset) {
        yaw=tween.yaw*(1-ease);
        tilt=tween.tilt*(1-ease);
      }
      if (t===1) tween=null;
      dirty=true;
    }
    if (dirty || delta) {
      elapsed+=delta;
      if (!flight) yaw=(yaw+spinRate*delta)%tau;
      if (glide && delta) {
        const before=glide.time/glide.duration;
        glide.time=Math.min(glide.duration,glide.time+delta);
        const t=glide.time/glide.duration;
        const step=(Math.cos(Math.PI*before)-Math.cos(Math.PI*t))/2;
        yaw=(yaw+step*glide.travel)%tau;
        tilt+=step*glide.pitch;
        if (t===1) glide=null;
      }
      dirty=!!tween;
      paint();
    }
    request();
  }
  function visibility() {
    clock.reset();
    if (frame) cancelAnimationFrame(frame);
    frame=0;
    schedule();
  }
  new IntersectionObserver(entries=>{
    const entry=entries[entries.length-1];
    inView=entry.isIntersecting && (!tools || entry.intersectionRatio>=.2);
    visibility();
  },{threshold:[0,.2]}).observe(canvas);
  document.addEventListener('visibilitychange',visibility);
  function setMotion(value) {
    running=value;
    if (!running) glide=null;
    clock.reset();
    control.textContent=running?'Ⅱ':'▶';
    control.title=running?'Pause globe animation':'Play globe animation';
    control.setAttribute('aria-label',control.title);
    updateTour();
    schedule();
  }
  control.hidden=false;
  control.onclick=()=>{
    userPaused=running;
    setMotion(!running);
    if (running && !flight) tools?.resume?.();
  };
  setMotion(running);
  reduced.addEventListener('change',()=>{if (reduced.matches) { endFlight(); setMotion(false); }});
  function pause() {
    if (running) setMotion(false);
  }
  if (tools?.advance) {
    region.addEventListener('focusin',e=>{
      if (e.target.tabIndex>=0 && e.target!==control && e.target.matches(':focus-visible')) pause();
    });
  }
  for (const event of ['pointerdown','keydown','change','click']) {
    region.addEventListener(event,e=>{
      if (e.target!==control && e.isTrusted && e.key!=='Tab') pause();
    },true);
  }
  function paint() {
    const w=canvas.clientWidth,h=canvas.clientHeight,dpr=Math.min(2,window.devicePixelRatio||1);
    if (!w || !h) return;
    if (canvas.width!==Math.round(w*dpr) || canvas.height!==Math.round(h*dpr)) {
      canvas.width=Math.round(w*dpr);
      canvas.height=Math.round(h*dpr);
    }
    ctx.setTransform(dpr,0,0,dpr,0,0);
    ctx.clearRect(0,0,w,h);
    const cx=w/2,cy=h/2,r=Math.min(w*(tools ? .42 : .32),h*(tools ? .42 : .45))*zoom;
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
    function trace(points,surface=false,edge) {
      let connected=false,prev;
      for (const v of points) {
        const p=project(v);
        if (surface ? p.z<0 : !visible(p)) { connected=false; continue; }
        if (connected) {
          ctx.lineTo(p.x,p.y);
          if (edge) segments.push({a:prev,b:p,edge});
        } else ctx.moveTo(p.x,p.y);
        prev=p;
        connected=true;
      }
    }
    function line(points,color,width,edge) {
      ctx.beginPath();
      trace(points,false,edge);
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
    ocean.addColorStop(0,'#19699a');
    ocean.addColorStop(.76,'#092548');
    ocean.addColorStop(.97,'#103b63');
    ocean.addColorStop(1,'#71c6eb');
    dot(cx,cy,r,ocean);
    ctx.beginPath();
    if (!tools && !scene.hubs.length) {
      ctx.save();
      ctx.translate(cx,cy);
      ctx.rotate(-.32);
      ctx.translate(-cx,-cy);
    }
    // Clip each small tile at the horizon so far-side land never shows through.
    for (const ring of continents) {
      let prev=project(ring[ring.length-1]), started=false;
      for (const v of ring) {
        const p=project(v);
        if ((prev.z>=0)!==(p.z>=0)) {
          const t=prev.z/(prev.z-p.z);
          const x=prev.x+(p.x-prev.x)*t, y=prev.y+(p.y-prev.y)*t;
          if (started) ctx.lineTo(x,y);
          else ctx.moveTo(x,y);
          started=true;
        }
        if (p.z>=0) {
          if (started) ctx.lineTo(p.x,p.y);
          else ctx.moveTo(p.x,p.y);
          started=true;
        }
        prev=p;
      }
      if (started) ctx.closePath();
    }
    const land=ctx.createRadialGradient(cx-r*.42,cy-r*.5,0,cx,cy,r*1.08);
    land.addColorStop(0,tools?'#53ac9e':'#7bc6a4');
    land.addColorStop(.58,tools?'#266f74':'#378a80');
    land.addColorStop(.94,'#164363');
    land.addColorStop(1,'#74c8da');
    ctx.fillStyle=land;
    ctx.fill('evenodd');
    ctx.beginPath();
    for (const path of grid) trace(path,true);
    ctx.strokeStyle='#a3edff24';
    ctx.lineWidth=.7;
    ctx.stroke();
    const rim=ctx.createRadialGradient(cx,cy,r*.88,cx,cy,r);
    rim.addColorStop(0,'#38c5ff00');
    rim.addColorStop(.88,'#48c6ff38');
    rim.addColorStop(1,'#a5f4ffdb');
    dot(cx,cy,r,rim);

    // Sample the actual 3D path so the glow disappears behind the globe.
    function pulse(path,phase,color,size,opacity=1) {
      const count=path.length-1;
      let previous=null;
      ctx.lineCap='round';
      ctx.strokeStyle=color;
      for (let j=12;j>=0;j--) {
        const t=phase-j*.01;
        if (t<0 || t>=1) continue;
        const index=Math.floor(t*count), mix=t*count-index;
        const from=path[index],to=path[index+1];
        const p=project([from[0]+(to[0]-from[0])*mix,from[1]+(to[1]-from[1])*mix,from[2]+(to[2]-from[2])*mix]);
        if (!visible(p)) { previous=null; continue; }
        if (previous) {
          const strength=1-j/12;
          ctx.globalAlpha=opacity*strength;
          ctx.beginPath();
          ctx.moveTo(previous.x,previous.y);
          ctx.lineTo(p.x,p.y);
          ctx.lineWidth=size*(.4+strength);
          ctx.stroke();
        }
        previous=p;
        if (!j) {
          ctx.globalAlpha=opacity;
          dot(p.x,p.y,size*2.5,color+'42');
          dot(p.x,p.y,size,'#ffffff');
        }
      }
      ctx.lineCap='butt';
      ctx.globalAlpha=1;
    }
    if (!tools && !scene.hubs.length) {
      line(rings[0],'#9bfff1ce',1.35);
      line(rings[1],'#b3acffcd',1.35);
      for (const [i,j] of [[0,9],[1,52],[1,11],[0,68]]) {
        if (elapsed) {
          pulse(rings[i],(j/160+elapsed/11500)%1,'#81ffed',3.2);
          continue;
        }
        const p=project(rings[i][j]);
        if (visible(p)) {
          dot(p.x,p.y,11,'#84ffea30');
          dot(p.x,p.y,4,'#bdfff6');
        }
      }
      ctx.restore();
      return;
    }
    segments=[];
    const fade=running && !reduced.matches ? Math.min(1,(elapsed-sceneStart)/450) : 1;
    const geographic=scene.hubs[0]?.geo;
    const scale=Math.round(r/(w<450?30:24)*8)/8;
    if (geographic && (!clustered || scale!==clusterScale)) {
      clusterScale=scale;
      clustered=clusterMap(scene,scale,1);
    }
    const layer=geographic?clustered:scene;
    for (const edge of layer.arcs) {
      const opacity=edge.incoming ? fade : 1;
      ctx.globalAlpha=opacity;
      const selected=active?.links.has(edge) || (active && edge.originals?.some(link=>active.links.has(link))) || hovered===edge || hovered===edge.target || hovered===edge.hub;
      if (active && !selected) {
        line(edge.path,'#96afd045',1,edge);
        continue;
      }
      const accent=edge.fresh?'#ffca7a':edge.hub.color;
      const multi=edge.hub.geo && scene.hubs.length>1;
      const highlight=multi?accent:'#83fce5';
      line(edge.path,selected?highlight:accent+'bf',selected?2.6:edge.fresh?2:1.5,edge);
      if (elapsed) pulse(edge.path,(elapsed/(2000+edge.path.length*22)+edge.phase)%1,selected?highlight:accent,selected?3.4:2.5,opacity);
    }
    const labels=[];
    targets=[...scene.hubs,...layer.nodes].map(node=>({...project(node.point),node})).filter(p=>p.z>=0);
    if (active) targets.sort((a,b)=>Number(active.points.has(b.node))-Number(active.points.has(a.node)));
    for (const p of targets) {
      const node=p.node;
      const selected=node===active?.root;
      const dim=active && !active.points.has(node) &&
        !(node.cluster && node.members.some(m=>active.points.has(m)));
      if (node.cluster) {
        const count=node.members.length, colors=node.hubs.map(h=>h.color);
        ctx.globalAlpha=dim ? .72 : 1;
        dot(p.x,p.y,18,'#08192ee6');
        for (const [i,color] of colors.entries()) {
          ctx.beginPath();
          ctx.arc(p.x,p.y,14,tau*i/colors.length-1.57,tau*(i+1)/colors.length-1.57);
          ctx.strokeStyle=color;
          ctx.lineWidth=3;
          ctx.stroke();
        }
        ctx.fillStyle='#fff';
        ctx.font='bold 13px system-ui';
        ctx.fillText(String(count),p.x-ctx.measureText(String(count)).width/2,p.y+4.5);
        continue;
      }
      ctx.globalAlpha=dim ? .32 : node.incoming ? fade : 1;
      const cve=node.row?.kind==='CVE';
      const fresh=node.group?.fresh?.has(node.row.key);
      const color=node.color||(fresh?'#ffca7a':cve?'#91daff':node.group.color || '#7bfadd');
      if (fresh && !dim) {
        ctx.beginPath();
        ctx.arc(p.x,p.y,11+(running?2*Math.sin(elapsed/380):0),0,tau);
        ctx.strokeStyle='#ffca7ac9';
        ctx.lineWidth=1.5;
        ctx.stroke();
      }
      const size=node.hub?8:selected?7:4.5;
      dot(p.x,p.y,size+7,color+'32');
      dot(p.x,p.y,size+1,'#09152d');
      if (node.geo) {
        ctx.fillStyle=scene.hubs.length>1?color:'#ffbe83';
        ctx.beginPath();
        ctx.moveTo(p.x,p.y-10);
        ctx.lineTo(p.x+10,p.y);
        ctx.lineTo(p.x,p.y+10);
        ctx.lineTo(p.x-10,p.y);
        ctx.closePath();
        ctx.fill();
      } else dot(p.x,p.y,size,color);
      if (selected) {
        dot(p.x,p.y,3,'#fff');
        ctx.strokeStyle='#fff';
        ctx.lineWidth=1.6;
        ctx.beginPath();
        ctx.arc(p.x,p.y,size+4,0,tau);
        ctx.stroke();
      }

      if (cve) {
        ctx.strokeStyle='#d2f6ff';
        ctx.lineWidth=1.5;
        ctx.strokeRect(p.x-size-2,p.y-size-2,2*size+4,2*size+4);
      }
      if (node.group?.geo && scene.hubs.length>1 && !selected && !active?.points.has(node)) continue;
      if (!node.hub && !node.group?.geo && !selected && (!cve || (w<450 && scene.hubs.length>4 && !active?.points.has(node)))) continue;
      const text=(node.hub?node.label:node.short)+(selected && active.more?'  +'+active.more.toLocaleString():'');
      ctx.font='bold '+(w<420?11:13)+'px system-ui';
      const width=Math.ceil(ctx.measureText(text).width)+16;
      const left=clamp(p.x-width/2,2,w-width-2);
      const positions=[p.y-39,p.y+14,p.y-69,p.y+44];
      if (node.hub) positions.splice(2,0,p.y-12);
      for (const y of positions) {
        if ((w<450 && y<45 && left+width>w-50) || left>p.x+12 || left+width<p.x-12 || y<0 || y+25>h ||
          targets.some(q=>{
            const gap=q.node.cluster?18:8;
            return q!==p && q.x>left-gap && q.x<left+width+gap && q.y>y-gap && q.y<y+25+gap;
          }) ||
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
    ctx.globalAlpha=1;
    targets.push(...labels);
    if (cursor && running) refreshPreview(cursor);
  }
  function maxZoom() { return scene.hubs[0]?.geo ? 6 : 3; }
  function zoomTo(value,smooth=false,resetView=false) {
    endFlight();
    const target=clamp(value,.7,maxZoom());
    tween=null;
    if (smooth && !reduced.matches && inView) {
      tween={start:performance.now(),zoom,target,reset:resetView,tilt,yaw:Math.atan2(Math.sin(yaw),Math.cos(yaw))};
    } else {
      zoom=target;
      if (resetView) yaw=tilt=0;
    }
    if (tools) tools.scale.textContent=Math.round(target*100)+'%';
    schedule();
  }
  function rotate(dx,dy) {
    endFlight();
    if (tween) zoomTo(zoom);
    yaw=(yaw+dx)%tau;
    tilt=clamp(tilt+dy,-Math.PI/2,Math.PI/2);
    schedule();
  }
  function reset() {
    const report=scene.hubs[0];
    if (report?.geo) {
      zoomTo(1);
      render.center(report.origin);
    } else zoomTo(1,true,true);
  }
  function stepZoom(factor) {zoomTo((tween?.target ?? zoom)*factor,true);}
  if (tools) {
    tools.minus.onclick=()=>stepZoom(.8);
    tools.plus.onclick=()=>stepZoom(1.25);
    tools.reset.onclick=reset;
  }
  canvas.onkeydown=e=>{
    const keys={ArrowLeft:()=>rotate(-.2,0),ArrowRight:()=>rotate(.2,0),ArrowUp:()=>rotate(0,-.2),
      ArrowDown:()=>rotate(0,.2),Home:reset,'+':()=>stepZoom(1.25),'=':()=>stepZoom(1.25),'-':()=>stepZoom(.8)};
    if (Object.hasOwn(keys,e.key)) {e.preventDefault();keys[e.key]();}
  };
  canvas.addEventListener('wheel',e=>{
    if (e.ctrlKey || (!tools && document.activeElement!==canvas) ||
        (zoom===maxZoom() && e.deltaY<0) || (zoom===.7 && e.deltaY>0)) return;
    e.preventDefault();
    pause();
    zoomTo(zoom*Math.exp(-clamp(e.deltaY,-160,160)*.002));
  },{passive:false});
  const pointers=new Map();
  const gap=()=>{
    const [a,b]=pointers.values();
    return Math.max(1,Math.hypot(a.clientX-b.clientX,a.clientY-b.clientY));
  };
  let dragged=false;
  function hitTest(e) {
    const box=canvas.getBoundingClientRect(), x=e.clientX-box.left,y=e.clientY-box.top;
    const touch=e.pointerType==='touch';
    let nearest,dist=touch?17:10;
    for (const t of targets) {
      if (t.width) {
        if (x>=t.left && x<=t.left+t.width && y>=t.y && y<=t.y+25) return t.node;
        continue;
      }
      const delta=Math.hypot(x-t.x,y-t.y);
      if (t.node.cluster && delta<(touch?21:17)) return t.node;
      if (delta<dist) {nearest=t.node;dist=delta;}
    }
    return nearest || closestArc(segments,x,y,touch?11:6);
  }
  function picked(hit) {
    if (!hit?.target) return hit;
    if (hit.target.cluster) return hit.target;
    const group=hit.hub;
    return {row:group.members?.get(hit.target.row.key) || hit.target.row,group};
  }
  function refreshPreview(e) {
    const hit=hitTest(e);
    if (!hit) return clearPreview();
    if (hovered!==hit) {
      hovered=hit;
      canvas.style.cursor='pointer';
      const target=picked(hit);
      const [title,detail]=target.cluster ?
        [target.members.length+' nearby IPs · Click to zoom',target.hubs.map(h=>h.label).join(' · ')] : tools.preview(target);
      const heading=document.createElement('b');
      heading.textContent=title;
      tip.replaceChildren(heading,document.createTextNode(detail));
      tip.hidden=false;
    }
    tip.style.top=(e.clientY-canvas.getBoundingClientRect().top>canvas.clientHeight/2?canvas.offsetTop+8:
      canvas.offsetTop+canvas.clientHeight-tip.offsetHeight-8)+'px';
  }
  canvas.onpointerleave=unhover;
  canvas.addEventListener('keydown',unhover);
  canvas.addEventListener('wheel',unhover);
  canvas.onpointerdown=e=>{
    unhover();
    if (e.button!==0) return;
    canvas.setPointerCapture(e.pointerId);
    pointers.set(e.pointerId,e);
    dragged=pointers.size>1;
  };
  canvas.onpointermove=e=>{
    const last=pointers.get(e.pointerId);
    if (!last) {
      if (!tools?.preview || e.pointerType==='touch' || pointers.size) return;
      cursor={clientX:e.clientX,clientY:e.clientY};
      if (!running || !inView) {
        refreshPreview(cursor);
        schedule();
      }
      return;
    }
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
    if (dirty) paint();
    const hit=hitTest(e);
    onPick(!spotlight && hit===active?.root ? null : picked(hit) || null);
  };
  new ResizeObserver(()=>{
    // Paused canvases also need a new backing buffer before the next hit test.
    if (!running && canvas.clientWidth) paint();
    else schedule();
  }).observe(canvas);
  if (canvas.clientWidth) paint();
  function render(groups,selection,recenter=false) {
    endFlight();
    if (running && !recenter) clearPreview();
    else unhover();
    if (groups!==groupsShown) {
      glide=null;
      touring=!!tools?.touring?.();
      tour.reset();
      updateTour();
      clustered=null;
      if (scene.hubs[0]?.geo && zoom>1) zoomTo(1);
      groupsShown=groups;
      sceneStart=elapsed;
      const continuing=touring && !recenter && !tools?.mapTour?.();
      scene=continuing ? orbitScene(groups,{yaw:yaw+spinRate*storyDuration/2,tilt},scene) : orbitScene(groups);
    }
    spotlight=false;
    active=orbitFocus(scene,selection);
    if (recenter) reset();
    schedule();
    return active?.links.size || 0;
  }
  render.center=place=>{
    endFlight();
    const [lon,lat]=geoAngles(place);
    tween=null;
    yaw=-lon;
    tilt=-lat;
    schedule();
  };
  render.clusters=()=>{
    const w=canvas.clientWidth,h=canvas.clientHeight;
    if (!w || !h || !scene.hubs[0]?.geo) return [];
    return clusterMap(scene,Math.min(w,h)*.42,w<450?30:24).nodes.filter(n=>n.cluster);
  };
  render.reset=reset;
  render.expand=(cluster,inspecting)=>{
    render.center(mapCenter(cluster.members.map(m=>m.row.place)));
    zoomTo(inspecting?Math.max(zoom,2.2):zoom*2.2,true);
  };
  render.playing=()=>running;
  render.autoplay=()=>{
    if (!userPaused && !reduced.matches) setMotion(true);
  };
  render.spotlight=(node,place)=>{
    active=orbitFocus(scene,node);
    spotlight=!!active;
    if (flight) tour.reset();
    endFlight();
    glide=null;
    if (node.cluster && active) {
      tween=null;
      const spread=Math.max(...node.members.map(n=>Math.hypot(...n.point.map((v,i)=>v-node.point[i]))));
      const plan=clusterFlight(yaw,tilt,zoom,place,spread);
      if (running && !reduced.matches) {
        flight=plan;
        tour.reset(plan.duration);
      } else {
        tour.reset();
        render.center(place);
        if (!reduced.matches) zoomTo(plan.peak);
        story?.classList.add('visible');
      }
      updateTour();
      schedule();
      return;
    }
    if (zoom>1.1) zoomTo(1,running);
    if (active) {
      // Keep turning forward. Only accelerate when the next location is far
      // from the visible hemisphere. Never rewind the camera at a set boundary.
      // Frame the highlighted location together with its report diamonds.
      const anchors=[...active.points].filter(p=>p.hub).map(({point:[x,y,z]})=>({
        lon:15+Math.atan2(x,z)*360/tau,lat:-Math.asin(y)*360/tau
      }));
      const target=mapCenter([place,place,...anchors]);
      if (!running || reduced.matches) {
        tour.reset();
        updateTour();
        render.center(target);
        return;
      }
      const [lon,lat]=geoAngles(target);
      const distance=Math.atan2(Math.sin(-lon-yaw),Math.cos(-lon-yaw));
      const travel=distance<-.98?distance+tau-.28:Math.max(0,distance-.28);
      glide={travel,pitch:-lat-tilt,time:0,duration:1600+travel*700};
    }
    schedule();
  };
  render.pause=pause;
  return render;
}
if (typeof document==='undefined') module.exports={clusterFlight,flightFrame,clusterMap,mapCenter,route,discoveryClock,closestArc,orbitScene,orbitFocus,motionClock};
else {
  const preview=document.getElementById('previewSphere');
  if (preview) {
    const recent=advisoryTopics().filter(t=>t.fresh.size);
    const draw=createWorld(preview,node=>{
      if (!node) return;
      const hub=node.hub?node:node.group;
      window.swiftAdvisories?.open(node.row?.key || hub.rows[0].key,hub.label);
    });
    if (draw && recent.length) {
      preview.setAttribute('aria-label','New SwiftIOC links. Tap a name or gold line to see the source. Positions are illustrative.');
      preview.parentElement.classList.add('linkPreview');
      const families=new Set();
      const varied=[],rest=[];
      for (const topic of recent) {
        const kind=topic.kind.startsWith('Ransomware')?'Ransomware':topic.kind;
        (families.has(kind)?rest:varied).push(topic);
        families.add(kind);
      }
      const groups=[...varied,...rest].slice(0,6).map((topic,index)=>({
        index,label:topic.name,rows:[...topic.fresh].slice(0,2).map(key=>topic.rows.get(key)),
        color:topic.kind.startsWith('Ransomware')?'#ffb38c':'#c4afff',
        fresh:topic.fresh,short:row=>row.key
      }));
      draw(groups,null);
    }
  }
}
