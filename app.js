'use strict';
// Diagram coordinates use the same product data on phones, desktops and paper.
function createArchitecture({equipment,rect,glyph,label,edge,badge,black,gray,white,line,green,blue,purple,red,mint,sky,lilac,rose}){
 const palette={
  bigip:['#ae1032','#fff2f4','#efb4c1'],xc:['#086a36','#eef9f1','#9ed4b2'],
  platform:['#193f93','#eff5ff','#aebfe9'],nginx:['#007446','#effbf6','#9fd9bf'],ai:['#4931a7','#f4f1ff','#c1b8ef']
 };
 const widthOf=t=>Array.from(t).reduce((n,c)=>n+(/[ -~]/.test(c)?(/[iIl1 .,·]/.test(c) ? 0.34 : /[MW@]/.test(c) ? 0.94 : .63):.996),0);
 const textAt=(x,y,t,size,color,weight,w,align='middle')=>label(x,y,t,Math.min(size,w/Math.max(1,widthOf(t))).toFixed(2),color,weight,align);
 const disk=(x,y,r,fill,stroke='none',sw=1)=>`<circle cx="${x}" cy="${y}" r="${r}" fill="${fill}" stroke="${stroke}" stroke-width="${sw}"/>`;
 // A TLS-terminating proxy negotiates two independent connections.
 function tls(nodes,{client,server},small){
   const navy='#123266';
   const states={
     hybrid:['하이브리드','X25519MLKEM768',green,mint,'shield'],
     classic:['기존 방식','X25519','#844b07','#fff3dd','lock'],
     failed:['협상 실패','공통 그룹 없음',red,rose,'deny'],
     idle:['요청 미전달','협상 생략',gray,'#eef1f6','server']
   };
   const compact=server==='idle';
   const desc=(j,v)=>['Client SSL','Server SSL'][j]+' · '+states[v].slice(0,2).join(' · ');
   const alt=nodes[0][1]+' → '+desc(0,client)+' → '+nodes[1][1]+(compact?' / '+desc(1,server):' → '+desc(1,server)+' → '+nodes[2][1]);
   let s='';
   const legs=[client,server];
   if(small){
     for(const [i,v] of legs.entries()){
       const [title,group,c,bg,k]=states[v],y=83+196*i;
       s+=rect(12,y,328,110,bg,'none',14);
       if(v!=='idle')s+=edge([[54,y-9],[54,y+117]],c,v==='failed',v!=='failed',2.6);
       s+=disk(54,y+55,21,white,c,1.5)+glyph(54,y+55,k,25,c);
       s+=label(97,y+29,i?'02  Server SSL':'01  Client SSL',14,gray,620,'start')+
         label(97,y+56,title,17,c,750,'start')+label(97,y+82,group,16,black,630,'start');
     }
     for(const [i,[k,name,sub]] of nodes.entries()){
       const y=9+196*i,center=i===1,ink=center?white:i===2&&compact?gray:navy;
       s+=rect(12,y,328,65,center?navy:white,center?navy:line,14)+glyph(54,y+32,k,34,ink)+
         label(97,y+27,name,17,ink,740,'start')+label(97,y+49,center&&compact?'TLS 연결 실패':sub,14,center?'#d9e8ff':gray,530,'start');
     }
     return [352,476,s,alt];
   }
   for(const [i,v] of legs.entries()){
     const [title,group,c,bg,k]=states[v],x=i?660:280;
     s+=rect(i?475:10,13,455,237,bg,'none',21);
     s+=label(i?715:225,47,i?'02   서버 구간  ·  Server SSL':'01   사용자 구간  ·  Client SSL',17,c,710);
     if(v!=='idle')s+=edge([[x-97,133],[x+93,133]],c,v==='failed',v!=='failed',2.7);
     s+=disk(x,133,23,white,c,1.6)+glyph(x,133,k,27,c)+label(x,91,title,17,c,750)+
       textAt(x,190,group,16,black,670,181);
   }
   for(const [i,[k,name,sub]] of nodes.entries()){
     const x=[106,470,834][i],w=i===1?186:154,ink=i===1?white:i===2&&compact?gray:navy;
     s+=rect(x-w/2,71,w,146,i===1?navy:white,i===1?navy:line,16)+glyph(x,112,k,44,ink)+
       label(x,163,name,19,ink,740)+label(x,190,i===1&&compact?'TLS 연결 실패':sub,14,i===1?'#d9e8ff':gray,520);
   }
   s+=rect(10,261,920,42,sky,'none',12)+label(470,288,compact?'사용자 구간에서 연결 실패  ·  업무 요청이 원본 서버에 도달하지 않음':'TLS 1.3  ·  각 연결의 ServerHello에서 선택된 키 교환 그룹 확인',16,navy,670);
   return [940,315,s,alt];
 }
 function map(p,i,small){
   const d=p.brochure,mode=d.modes[i][2];
   if(d.layout==='tls')return tls(d.nodes,mode,small);
   if(mode.art)return portfolio(p,mode.art,small);
   const {route,stop,focus,patch={}}=mode;
   const nodes=d.nodes.map((n,j)=>patch[j]||n);
   const [accent,tint,border]=palette[p.category];
   const strokeOff='#d6dfe8',lost='#b91b34';
   const arr=(points,on=true,bad=false,dashed=false,color=accent)=>edge(points,bad?lost:on?(color===accent?'#007b73':color):'#b4bfcd',bad||!on||dashed,on||bad,on||bad?2.8:1.45);
   const onA=['a','top','both'].includes(route), onB=['b','bottom','both'].includes(route);
   const incomingA=route!=='b',incomingB=route!=='a';
   const content=(w,h,s,description)=>[w,h,s,description];
   const alt=t=>t.map(k=>nodes[k][1]).join(' → ');
   function tile(idx,cx,cy,w,h,on=true,hot=false,side=false,theme=accent){
     const [k,name,sub]=nodes[idx],bad=stop===idx;
     const x=cx-w/2,y=cy-h/2;
     const tone=bad?lost:on?theme:'#8090a1',focus=hot&&on&&!bad;
     const body=rect(x,y+3,w,h,'#e0e8ee','none',8)+rect(x,y,w,h,focus?'#18334f':bad?'#fff2f2':on?white:'#f2f5f8',bad?lost:focus?'#18334f':'#cbd6df',8,1.2);
     const ink=bad?lost:focus?white:on?'#192f46':'#617386',detail=focus?'#cee3f2':gray;
     const mark=bad?disk(x+w-10,y+9,11,lost)+glyph(x+w-10,y+9,'x',14,white):'';
     const ax=side?x+32:cx,ay=side?cy:cy-h*.19;
     const rack=['server','laptop','user'].includes(k)||k==='ltm'&&p.category==='bigip';
     const symbol=rack?(focus?disk(ax,ay,side?21:h>=120?33:24,'#e1ebf4'):'')+equipment(k==='ltm'?'appliance':k,ax,ay,side?36:h>=120?53:39,tone,!on):
       disk(ax,ay,side?20:h>=120?26:21,focus?'#315271':bad?rose:!on?'#e3e9ef':theme===accent?tint:sky)+
       glyph(ax,ay,k,side?24:h>=120?31:25,focus?'#bdf1e6':tone);
     const rule=focus?rect(x+8,y+9,4,h-18,'#5ddbc2','none',2):'';
     const font=small?15:17;
     if(side){
       const space=w-(d.layout==='process'?109:69);
       return body+rule+symbol+textAt(x+59,cy-3,name,font,ink,710,space,'start')+
         textAt(x+59,cy+18,sub,small?13:14,detail,510,space,'start')+mark;
     }
     return body+rule+symbol+textAt(cx,cy+h*.175,name,font,ink,730,w-18)+textAt(cx,cy+h*.365,sub,small?13:14,detail,510,w-16)+mark;
   }
   function branch(fan){
     const incoming=fan?[0,1].filter(i=>i?incomingB:incomingA).map(i=>nodes[i][1]).join(' · ')+' → '+nodes[2][1]:alt([0,1,2]);
     const outgoing=[3,4].filter(i=>i===3?onA:onB).map(i=>nodes[i][1]).join(' · ');
     const desc=incoming+' → '+outgoing+(stop===undefined?'':' / 중단 지점 '+nodes[stop][1]);
     let s='';
     if(small){
       if(fan){
         s+=tile(0,88,62,152,100,incomingA)+tile(1,264,62,152,100,incomingB)+
           arr([[88,112],[88,139],[141,139],[141,168]],incomingA)+arr([[264,112],[264,139],[211,139],[211,168]],incomingB);
       }else{
         s+=tile(0,176,45,314,62,true,false,true)+arr([[176,76],[176,98]])+
           tile(1,176,132,314,62,true,false,true)+arr([[176,163],[176,185]]);
       }
       const mid=fan?213:229;
       s+=tile(2,176,mid,250,82,true,true,true)+
         arr([[141,mid+41],[141,mid+69],[88,mid+69],[88,mid+94]],onA,stop===3)+
         arr([[211,mid+41],[211,mid+69],[264,mid+69],[264,mid+94]],onB,stop===4)+
         tile(3,88,mid+149,152,104,onA,true)+tile(4,264,mid+149,152,104,onB,true);
       return content(352,mid+216,s,desc);
     }
     const endX=fan?676:696;
     s+=rect(6,9,fan?285:410,310,'#f6f8fb','none',10)+rect(fan?308:425,9,fan?305:218,310,'#eaf1f6','none',10)+rect(endX,9,934-endX,310,'#f6f8fb','none',10);
     if(fan){
       s+=tile(0,133,83,230,104,incomingA,false)+tile(1,133,245,230,104,incomingB,false)+
         arr([[248,83],[306,83],[306,140],[353,140]],incomingA)+arr([[248,245],[306,245],[306,188],[353,188]],incomingB)+
         tile(2,470,164,227,140,true,true);
     }else{
       s+=tile(0,102,164,177,123)+arr([[191,164],[221,164]])+tile(1,314,164,178,123)+
         arr([[403,164],[434,164]])+tile(2,533,164,191,136,true,true);
     }
     const x=fan?584:629, split=fan?635:665, left=fan?692:712;
     s+=arr([[x,144],[split,144],[split,83],[left-4,83]],onA,stop===3)+
        arr([[x,184],[split,184],[split,245],[left-4,245]],onB,stop===4)+
        tile(3,(left+922)/2,83,922-left,112,onA,true)+tile(4,(left+922)/2,245,922-left,112,onB,true);
     return content(940,328,s,desc);
   }
   function lanes(){
     const down=d.bridge==='down',hasBridge=d.layout==='control';
     const colors=[accent,p.category==='platform'?purple:blue];
     let s='';
     for(let l=0;l<2;l++){
       const start=3*l,active=l?onB:onA,theme=colors[l];
       const blocked=Number.isInteger(stop)&&stop>=start&&stop<start+3;
       const through=j=>!blocked||start+j<=stop;
       const y=l?245:83, x=l?269:83, ink=active?theme:gray;
       if(small){
         s+=rect(x-77,9,154,449,active?(l?sky:tint):'#f7f9fb',active?(l?'#bbcff2':border):strokeOff,14);
         s+=rect(x-70,18,140,28,ink,'none',12)+textAt(x,37,d.lanes[l],13,white,700,132);
       }else{
         s+=rect(10,y-67,920,134,active?'#edf3f8':'#f6f8fa',line,10)+rect(10,y-67,148,134,active?'#1b354d':'#e5ebf0','none',9);
         s+=glyph(86,y-17,l?'layers':'network',30,active?'#96e4d9':gray)+textAt(86,y+22,d.lanes[l],15,active?white:gray,700,132);
       }
       for(let j=0;j<3;j++){
         const idx=start+j, show=active&&through(j), cy=108+j*145, cx=262+j*271;
         if(j>0&&through(j)){
           s+=arr(small?[[x,cy-93],[x,cy-55]]:[[cx-170,y],[cx-105,y]],show,stop===idx,l===1,theme);
         }
         s+=small?tile(idx,x,cy,140,103,show,j===1,false,theme):tile(idx,cx,y,202,106,show,j===1,false,theme);
       }
     }
     if(hasBridge){
       const arrPoints=small?[[153,253],[196,253]]:[[533,136],[533,189]];
       if(!down)arrPoints.reverse();
       s+=arr(arrPoints,true,false,true,gray);
     }
     const desc=d.lanes.flatMap((n,l)=>{
       if(!(l?onB:onA))return [];
       const start=l*3;
       const halted=stop>=start&&stop<start+3;
       return [n+' '+alt([start,start+1,start+2].filter(i=>!halted||i<=stop))+(halted?'에서 중단':'')];
     }).join(' / ')+(hasBridge?' / '+alt(down?[1,4]:[4,1]):'');
     return content(small?352:940,small?468:328,s,desc);
   }
   function process(){
     let s='';
     const ok=j=>stop===undefined||j<=stop;
     for(let j=0;j<5;j++){
       const hot=j===focus,x=98+j*186,y=43+j*90;
       if(small){
         if(j&&ok(j))s+=arr([[176,y-56],[176,y-37]],ok(j),j===stop);
         s+=tile(j,176,y,316,66,ok(j),hot,true)+disk(312,y,13,hot?accent:'#e8edf5')+label(312,y+5,'0'+(j+1),12,hot?white:gray,680);
       }else{
         if(j&&ok(j))s+=arr([[x-107,155],[x-83,155]],ok(j),j===stop);
         s+=tile(j,x,155,158,139,ok(j),hot)+disk(x,84,16,stop===j?red:hot?accent:gray)+label(x,89,'0'+(j+1),13,white,700);
       }
     }
     if(!small){
       const c=stop===focus?red:accent;
       s+=edge([[98+focus*186,226],[98+focus*186,251]],c,true,false)+rect(20,251,900,48,stop===focus?rose:tint,'none',12)+
       textAt(470,281,'0'+(focus+1)+'   '+nodes[focus][1]+'   ·   '+nodes[focus][2],16,c,660,870);
     }
     return content(small?352:940,small?448:313,s,alt(nodes.map((_,i)=>i).filter(ok)));
   }
   function cycle(){
     const positions=small?[[88,73],[264,73],[264,321],[88,321]]:[[183,84],[757,84],[757,244],[183,244]];
     const links=small?[
       [[164,73],[185,73]],[[264,129],[264,261]],[[188,321],[167,321]],[[88,265],[88,133]]
     ]:[
       [[316,84],[387,84],[422,44],[518,44],[553,84],[620,84]],[[757,141],[757,183]],[[624,244],[553,244],[518,284],[422,284],[387,244],[320,244]],[[183,187],[183,145]]
     ];
     let s='';
     for(const [j,[x,y]] of positions.entries()){
       s+=arr(links[j],true,false,focus!==j,focus===j?accent:gray)+tile(j,x,y,small?152:266,small?112:114,true,focus===j,!small);
       if(!small)s+=badge(x,y-57,42,'0'+(j+1),white,focus===j?accent:gray,13);
     }
     s+=small?badge(176,197,140,d.center,white,accent,13):disk(470,164,85,tint,border)+disk(470,164,72,white,border)+glyph(470,146,'activity',36,accent)+textAt(470,189,d.center,17,accent,760,136);
     return content(small?352:940,small?394:328,s,alt([0,1,2,3,0]));
   }
   return ({split:()=>branch(false),fan:()=>branch(true),parallel:lanes,control:lanes,process,cycle})[d.layout]();
 }
 // The portfolio maps are conceptual relations. Lines here are not packet routes.
 function portfolio(p,art,small){
   const ref=p.brochure.portfolio, adsp=p.id==='adsp';
   const w=small?352:940, h=small?492:338;
   const brand='#006c30', ink='#124729';
   const fills=[blue,'#bb4908',brand,'#7336ad'];
   const {areas,center,before,after}=ref;
   function emblem(x,y,scale){
     let s='';
     if(adsp){
       s=disk(0,0,106,'#f2f5f7','#ebeff2');
       for(const [i,clr] of fills.entries()){
         const start=[-179,-89,91,1][i]*Math.PI/180;
         const arc=a=>[94*Math.cos(a),94*Math.sin(a)].join(' ');
         s+=`<path d="M${arc(start)} A94 94 0 0 1 ${arc(start+88*Math.PI/180)}" fill="none" stroke="${clr}" stroke-width="13"/>`;
       }
       s+=disk(0,0,84,'#141919')+glyph(0,-42,'layers',29,white)+label(0,-1,center,24,white,760)+label(0,25,'BIG-IP · NGINX',14,white,570)+label(0,44,'Distributed Cloud',14,white,570);
     }else{
       const ring=(y,rx,ry,c,b='none')=>`<ellipse cx="0" cy="${y}" rx="${rx}" ry="${ry}" fill="${c}" stroke="${b}" stroke-width="1.3"/>`;
       s=ring(79,124,30,'#e1e7e5')+ring(72,124,29,'#acbbb4')+ring(64,124,29,'#e9efeb')+
         ring(58,124,29,'#fff','#becdc6')+ring(56,109,24,'#d6e9db')+ring(52,96,23,'#689c74')+ring(45,96,23,'#f7fff8','#cadcce')+
         ring(45,85,19,'#5ba858')+ring(44,74,16,'#f2fff1')+ring(42,63,13,'#b0e3a9');
       const outline='M0 -105Q30 -82 73 -79L71 -27Q68 32 0 69Q-68 32 -71 -27L-73 -79Q-30 -82 0 -105Z';
       s+=`<path d="${outline}" fill="#b4c0ba" transform="translate(0,4)"/><path d="${outline}" fill="white" stroke="#cbd6cf" stroke-width="2"/><path d="${outline}" fill="#f7fff8" stroke="#136527" stroke-width="7" transform="scale(.87)"/>`;
       s+=glyph(0,-42,'cloud',39,brand)+label(0,-3,'F5 XC',22,ink,760)+label(0,20,p.id==='xc-waap'?'WAAP':'Services',17,brand,740);
     }
     return `<g transform="translate(${x} ${y}) scale(${scale})">${s}</g>`;
   }
   if(art==='areas'){
     let s='';
     const spots=small?[[87,65],[265,65],[87,427],[265,427]]:[[165,80],[775,80],[165,258],[775,258]];
     areas.forEach(([k,t,a,b],j)=>{
       const [x,y]=spots[j],c=adsp?fills[j]:brand;
       const x1=x<w/2?x+142:x-142, x2=x<w/2?365:575;
       s+=edge(small?[[x,y+(j<2?56:-56)],[x,j<2?155:337],[176,j<2?210:282]]:[[x1,y],[x2,y],[470,169]],c,true,false,1.7);
       s+=rect(x-(small?80:142),y-56,small?160:284,112,white,c,14,1.2);
       if(small){
         s+=glyph(x,y-33,k,23,c)+textAt(x,y-3,t,15,c,730,150)+textAt(x,y+18,a,12.5,black,530,150)+textAt(x,y+37,b,12,gray,510,150);
       }else{
         s+=disk(x-101,y,27,c)+glyph(x-101,y,k,29,white)+textAt(x-60,y-19,t,19,c,730,192,'start')+
         textAt(x-60,y+6,a,15,black,560,192,'start')+textAt(x-60,y+29,b,14,gray,510,192,'start');
       }
     });
     s+=emblem(w/2,h/2,small ? 0.84 : 1.08);
     return [w,h,s,center+' · '+areas.map(t=>t.slice(1).join(' ')).join(', ')];
   }
   let s='';
   const side=(col,labels)=>{
     const left=col===0,c=left?'#536277':brand;
     const x=small?11:(left?12:506), y=small?(left?9:272):17;
     const width=small?330:422,hh=small?213:302;
     const cx=x+width/2,dy=small?90:142;
     let block=rect(x,y,width,hh,left?'#f6f8fa':mint,left?line:'#b6d6c5',16);
     block+=badge(cx,y+24,small?200:249,left?'도입 전  ·  분산 운영':'도입 후  ·  '+center,white,c,small?14:16);
     const iconX=[cx-width*.31,cx,cx+width*.31], ay=y+dy;
     for(const [j,[k,txt]] of labels.nodes.entries()){
       const gx=iconX[j];
       block+=rect(gx-(small?44:55),ay-(small?38:53),small?88:110,small?76:106,white,left?line:'#afd3b7',12)+
         glyph(gx,ay-(small?10:14),k,small?25:35,c)+textAt(gx,ay+(small?21:28),txt,small?13:15,c,700,small?82:104);
       if(left)block+=edge([[gx,ay+(small?38:53)],[gx,y+hh-59]],gray,true,false,1.45);
       else block+=edge([[gx,ay+(small?38:53)],[gx,ay+(small?48:76)],[cx,ay+(small?48:76)],[cx,y+hh-59]],c,false,false,1.6);
     }
     block+=rect(x+14,y+hh-59,width-28,48,white,left?line:'#cae3cf',9)+textAt(cx,y+hh-29,labels.note,small?13:16,c,630,width-40);
     return block;
   };
   s=side(0,before)+side(1,after)+
     `<g transform="translate(${w/2} ${h/2}) rotate(${small?90:0})"><path d="M-16 -7H0V-16L18 0 0 16V7H-16Z" fill="${brand}"/></g>`;
   return [w,h,s,'도입 전 '+before.note+' / 도입 후 '+after.note];
 }
 return map;
}

// Shared vector drawing primitives. The two layouts use the same state and descriptions.
const Brochure = (()=>{
 const black='#142032', gray='#566579', line='#cfd8e3', white='#fff', red='#c61536', green='#067237', blue='#295bd3', purple='#5442ab';
 const rose='#fff1f3', mint='#ecf8f0', lilac='#f2f0ff', sky='#eff5ff';
 const art={
   laptop:'M4 4h16v13H4zM2 20h20M7 17h10M14 9a2 2 0 1 1-4 0 2 2 0 0 1 4 0M8 14q4-4 8 0',
   monitor:'M3 4h18v13H3zM8 21h8M12 17v4M6 11h3l2-4 2 7 2-4h3',
   inspect:'M11.5 21C6 19 3 14 3 10V5l9-3 9 3v5M17 14a4 4 0 1 1-8 0 4 4 0 0 1 8 0M16 17l5 5',
   brain:'M12 5c-1-5-7-3-6 1-3 0-4 4-2 6-3 3-1 7 2 7 1 4 6 3 6 0V5c1-5 7-3 6 1 3 0 4 4 2 6 3 3 1 7-2 7-1 4-6 3-6 0M6 6l2 2m10-2-2 2M6 19l2-3m10 3-2-3M4 12h2m14 0h-2M12 12l-2-2m2 4 2-2',
   firewall:'M3 4h18v16H3zM3 9h18M3 15h18M9 4v5m6 0v6M9 15v5',
   agent:'M6 6h12q3 0 3 3v8q0 3-3 3H6q-3 0-3-3V9q0-3 3-3zM12 2v4M10 2h4M1 11v5m22-5v5M8 11v2m8-2v2M9 16q3 2 6 0',
   message:'M4 3h16q2 0 2 2v11q0 2-2 2H9l-6 4V18l-1-2V5q0-2 2-2M7 8h10M7 12h6',
   chain:'M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4',
   approved:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M7 12l3 3 7-7',
   deny:'M8 2h8l6 6v8l-6 6H8l-6-6V8zM8.5 8.5l7 7m0-7-7 7',
   mask:'M3 8h18v8H3zM7 12h.1M12 12h.1M17 12h.1M5 4h14M5 20h14',
   expand:'M3 9V3h6m6 0h6v6m0 6v6h-6m-6 0H3v-6'
 };
 const rect=(x,y,w,h,bg=white,stroke=line,r=12,sw=1.4)=>`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${r}" fill="${bg}" stroke="${stroke}" stroke-width="${sw}"/>`;
 const label=(x,y,t,size=16,color=black,weight=640,anchor='middle')=>`<text x="${x}" y="${y}" text-anchor="${anchor}" fill="${color}" font-size="${size}" font-weight="${weight}">${esc(t)}</text>`;
 const glyph=(x,y,k,size=32,color=black)=>`<g transform="translate(${x-size/2} ${y-size/2}) scale(${size/24})" fill="none" stroke="${color}" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="${art[k]||paths[k]}"/></g>`;
 const badge=(x,y,w,name,c,bg=white,size=14)=>rect(x-w/2,y-13,w,26,bg,'none',13)+label(x,y+5,name,size,c,670);
 const dim=(disabled,s)=>disabled?`<g opacity=".32">${s}</g>`:s;
 function edge(points,color=black,dash=false,arrow=true,sw=2.2){
   const [x,y]=points.at(-1), [xp,yp]=points.at(-2), angle=Math.atan2(y-yp,x-xp)*180/Math.PI;
   return `<polyline points="${points.map(p=>p.join(',')).join(' ')}" stroke="${color}" stroke-width="${sw}" fill="none" stroke-linejoin="round" stroke-linecap="round"${dash?' stroke-dasharray="6 6"':''}/>`+
    (arrow?`<path transform="translate(${x} ${y}) rotate(${angle})" d="M-8 -5 0 0 -8 5" stroke="${color}" stroke-width="${sw}" stroke-linecap="round" stroke-linejoin="round" fill="none"/>`:'');
 }
 const node=(cx,cy,w,h,k,title,sub,c=black,bg=white,stroke=line)=>
   rect(cx-w/2,cy-h/2,w,h,bg,stroke,14)+glyph(cx,cy-19,k,34,c)+label(cx,cy+17,title,17,c,730)+label(cx,cy+38,sub,14,gray,520);
 const row=(x,y,w,h,k,title,desc,c=black,bg=white,stroke=line)=>
   rect(x,y,w,h,bg,stroke,11)+glyph(x+28,y+h/2,k,26,c)+label(x+51,y+h/2-2,title,15,c,730,'start')+label(x+51,y+h/2+16,desc,13,gray,510,'start');
 const pair=(x,y,w,idx,k,title,desc)=>rect(x,y,w,66,white,'#b9cbed',13)+glyph(x+31,y+33,k,31,blue)+label(x+57,y+28,idx+'  '+title,17,blue,710,'start')+label(x+57,y+49,desc,14,gray,550,'start');
 function sslo(mode,small){
   const skip=mode===1;
   if(small){
     return [
       row(14,10,324,56,'laptop','사내 단말','외부 웹 서비스에 TLS 접속'),
       edge([[176,66],[176,87]]),
       rect(14,90,324,269,'#fff9fa','#ecc2cc',15),
       badge(176,111,140,'BIG-IP SSLO',white,red),
       row(28,134,192,56,'lock',skip?'복호화 예외':'보안 정책 확인',skip?'TLS 암호화 유지':'검사 대상 복호화',red,white,'#ebc6cd'),
       dim(skip,edge([[66,190],[66,205]],blue)+row(28,208,192,56,'shield','01  인라인 IPS','검사 후 SSLO 복귀',blue,white,'#bfd0ee')+
       edge([[66,264],[66,277]],blue)+row(28,280,192,56,'file','02  인라인 DLP','검사 후 SSLO 복귀',blue,white,'#bfd0ee')+edge([[123,336],[123,347],[176,347],[176,375]],red)),
       edge([[220,162],[277,162],[277,347],[198,347],[198,375]],purple,true)+
       rect(231,212,93,70,lilac,'#d6cef8',10)+label(277,240,'예외 경로',14,purple)+label(277,262,'검사 생략',13,purple),
       row(14,378,324,58,'dns','외부 웹 서버',skip?'예외 정책에 따라 TLS 통과':'검사를 마치고 재암호화해 전송',green,mint,'#bfdccc')
     ].join('');
   }
   const client=node(81,107,136,110,'laptop','사내 단말','웹 브라우저');
   const service=node(859,107,136,110,'dns','외부 웹 서버','HTTPS');
   const top=rect(238,17,464,139,'#fff9fa','#e7a6b5',17)+badge(470,42,224,'BIG-IP SSL Orchestrator',white,red,15);
   const outside=edge([[149,107],[235,107]])+label(192,94,'TLS 접속',14)+
     edge([[702,107],[788,107]])+label(745,94,skip?'TLS 유지':'TLS 연결',14);
   const pipeline=glyph(316,87,'lock',28,red)+label(316,129,skip?'예외 정책':'정책 · 복호화',16,red,710)+
     dim(skip,edge([[375,105],[408,105]],red)+glyph(470,87,'chain',31,red)+label(470,129,'서비스 체인',16,red,710)+edge([[530,105],[563,105]],red))+
     glyph(625,87,'lock',28,red)+label(625,129,skip?'암호화 유지':'재암호화',16,red,710);
   const loops=pair(244,207,212,'01','shield','인라인 IPS','침입 탐지·방지')+pair(484,207,212,'02','file','인라인 DLP','정보 유출 검사')+
     [350,590].map(cx=>edge([[cx-39,156],[cx-39,204]],blue)+edge([[cx+39,207],[cx+39,159]],blue)+label(cx-64,186,'전달',14,blue,580)+label(cx+64,186,'복귀',14,blue,580)).join('');
   const bypass=edge([[256,156],[207,183],[207,303],[733,303],[733,183],[684,158]],purple,true)+badge(470,303,288,'예외 경로   ·   복호화 및 체인 생략',purple,lilac,15);
   return client+service+top+outside+pipeline+dim(skip,loops)+bypass;
 }
 // Small original equipment illustrations, drawn in local coordinates.
 function equipment(k,x,y,w,c,off=false){
   const ink=off?'#8392a0':'#172f49',body=off?'#b6c1ca':'#3b5875',light=off?'#b0bac4':'#79eacb';
   const block=(x,y,w,h,f,r=1)=>rect(x,y,w,h,f,'none',r);
   const path=(d,f)=>`<path d="${d}" fill="${f}"/>`;
   const repeat=(n,f)=>Array.from({length:n},(_,i)=>f(i)).join('');
   let s='<ellipse cx="0" cy="22" rx="47" ry="5" fill="#102b44" opacity=".09"/>';
   if(k==='appliance'){
     s+=path('M-50-8 -37-24H37L50-8Z',body)+path('M-45-10 -36-22H36L45-10Z',ink)+
       repeat(6,i=>block(-24+8*i,-20,4,8,body))+
       block(-50,-9,100,28,ink,3)+block(-49,-8,98,3,body)+block(-49,-6,18,24,c,2)+
       block(-27,-2,21,12,'#0c1b2e')+block(-25,0,17,8,off?body:'#427b98')+
       repeat(4,i=>block(-2+9*i,-1,7,7,'#091a29')+block(-1+9*i,0,5,3,'#879cac')+block(-1+9*i,9,4,2,light))+
       repeat(3,i=>block(38,-2+i*5,7,2,i===0?light:body))+
       glyph(-40,6,'ltm',14,white);
   }else if(k==='server'){
     s='<ellipse cx="0" cy="43" rx="46" ry="7" fill="#12314e" opacity=".1"/>'+path('M-44-25 -25-40H42L25-25Z','#adc1d2')+path('M25-25 42-40V26L25 42Z',body)+
     repeat(3,i=>block(-44,-25+i*23,69,21,ink,2)+block(-37,-18+i*23,5,6,c)+repeat(5,j=>block(-24+j*5,-18+i*23,2,7,'#577088'))+block(9,-17+i*23,9,4,light));
   }else if(k==='user'||k==='laptop'){
     s+=block(-39,-32,78,51,ink,4)+block(-35,-28,70,42,'#e9f3ff')+block(-35,-28,70,7,c)+repeat(3,i=>block(-31+i*5,-26,2.7,2.7,white))+glyph(0,-4,'user',30,ink)+path('M-39 18H39L50 26H-50Z','#96acbf')+block(-50,25,100,4,ink,2)+block(-12,21,24,3,'#dce6f0');
   }else{
     s=path('M-46-20 0-43 46-20V21L0 44 -46 21Z',ink)+path('M-46-20 0-43 46-20 0 4Z',body)+path('M0 4 46-20V21L0 44Z',c)+glyph(-19,8,k,26,white);
   }
   return `<g transform="translate(${x} ${y}) scale(${w/100})">${s}</g>`;
 }
 function ltm(mode,small){
   const fail=mode===1,flip=mode===2,sel=[3,1,2][mode];
   const navy='#142f4c',teal='#007b73',muted='#75879a',pale='#eaf1f7',alert='#b41c37';
   const choice=(j)=>j===sel,down=j=>fail&&j===3;
   const pin=(x,y,c)=>`<circle cx="${x}" cy="${y}" r="5" stroke="white" stroke-width="1.6" fill="${c}"/>`;
   const lab=(x,y,t,c=navy,sz=14,w=620)=>label(x,y,t,sz,c,w,'start');
   const zone=(x,w,no,t)=>rect(x,8,w,301,'#f4f7fa','#dce5ed',9,1)+lab(x+15,34,no,muted,13,650)+lab(x+44,34,t,navy,15,730);
   const lineTo=(pts,on)=>edge(pts,on?teal:'#9cafbe',false,on,on?3.4:1.6);
   const server=(j,x,y)=>{
     const color=down(j)?alert:choice(j)?teal:muted;
     return equipment('server',x,y,54,down(j)?alert:'#62d8b0',down(j))+
       lab(x+38,y-3,'WEB 0'+j,down(j)?alert:navy,15,750)+lab(x+38,y+17,down(j)?'장애 · 제외':choice(j)?'연결 선택':'정상',color,13)+
       (down(j)?glyph(x-32,y,'deny',20,alert):pin(x+112,y-9,color));
   };
   function box(n,x,y){
     const active=n===Number(flip),bad=!n&&flip,c=bad?alert:active?teal:muted;
     const status=bad?'장애':active?'Active':'Standby';
     return equipment('appliance',x,y,small?96:126,active?red:bad?alert:'#597494',!active)+
       label(x,y-(small?33:41),'LTM '+(n?'B':'A')+'  ·  '+status,small?14:16,c,740)+
       label(x,y+(small?40:48),bad?'장비 장애':active?'VIP 보유':'절체 대기',13,c,600);
   }
   if(small){
     const ax=flip?257:95;
     let v=equipment('laptop',44,35,65,navy)+lab(90,25,'클라이언트  ·  HTTPS',navy,15)+lab(90,50,'VIP   192.0.2.10:443',teal,15);
     v+=rect(6,92,340,144,'#f3f7fb',line,10)+lineTo([[176,62],[176,76],[ax,76],[ax,106]],true)+box(0,95,157)+box(1,257,157)+edge([[145,157],[207,157]],blue,true,false,1.6)+label(176,149,'HA',12,blue);
     v+=label(176,221,'BIG-IP LTM',13,navy,720);
     for(let j=1;j<=3;j++){
       let y=278+(j-1)*71;
       if(!choice(j)&&!down(j))v+=lineTo([[30,252],[30,y],[137,y]],false);
       v+=server(j,173,y)+lab(216,y+33,'10.0.0.'+(10+j),gray,12);
     }
     const end=278+(sel-1)*71;
     v+=lineTo([[ax,205],[ax,252],[30,252],[30,end],[137,end]],true);
     return v;
   }
   const ay=flip?242:101;
   let v=zone(5,271,'01','클라이언트')+zone(290,334,'02','BIG-IP LTM  /  HA 페어')+zone(638,297,'03','웹 서버 풀');
   v+=equipment('laptop',69,163,81,navy)+label(69,218,'브라우저',15,navy,700)+
     lab(147,143,'HTTPS',navy,15,740)+lab(147,182,'192.0.2.10:443',navy,15,700)+lab(147,204,'서비스 VIP',gray,13);
   v+=lineTo([[118,160],[333,160],[333,ay],[388,ay]],true)+pin(333,160,teal);
   v+=edge([[457,155],[457,184]],blue,true,false,1.7)+lab(470,171,flip?'그룹 인계 완료':'상태 확인 · 동기화',blue,13);
   v+=box(0,457,101)+box(1,457,242);
   v+=lab(545,ay-13,'새 연결',teal,14);
   for(let j of [1,2,3]){
     let y=83+83*(j-1);
     if(!choice(j)&&!down(j))v+=lineTo([[668,ay],[668,y],[705,y]],false);
   }
   const end=83+83*(sel-1);
   v+=lineTo([[524,ay],[668,ay],[668,end],[705,end]],true)+pin(668,ay,teal);
   for(let j of [1,2,3]){
     const y=83+83*(j-1);
     v+=server(j,742,y)+lab(780,y+35,'10.0.0.'+(10+j),gray,12,520);
   }
   return v;
 }
 function guardrails(mode,small){
   const rejectIn=mode===1,rejectOut=mode===2,mask=mode===3;
   const names=[
     ['message','사용자 질문','상담 앱'],
     ['inspect','입력 검사','지시 조작 · 정책 위반'],
     ['brain','모델 호출','LLM · RAG 선택'],
     ['shield','출력 검사','민감정보 · 유해 응답'],
     ['approved',mask?'가림 후 전달':'응답 전달',mask?'계좌 ****':'상담 앱에 표시']
   ];
   const stops=i=>(i>1&&rejectIn)||(i>3&&rejectOut);
   const test=i=>i===1||i===3;
   const fail=i=>(rejectIn&&i===1)||(rejectOut&&i===3);
   const scheme=i=>fail(i)?[red,rose,'#dd647b']:i===3&&mask?[purple,lilac,'#aa9be4']:test(i)?[green,mint,'#78c199']:[i===4?green:black,white,line];
   if(small){
     return names.map(([k,title,sub],i)=>{
       const y=11+i*88;
       const box=dim(stops(i),(i&&!(mask&&i===4)?edge([[99,y-25],[99,y-3]],green):'')+row(10,y,196,63,k,title,sub,...scheme(i)));
       if(!test(i))return box;
       const redact=mask&&i===3,c=redact?purple:red;
       return box+(redact?edge([[288,y+63],[288,394],[209,394]],purple):'')+dim(stops(i),edge([[206,y+31],[231,y+31]],c,true)+rect(234,y,108,63,redact?lilac:rose,'none',11)+
         label(288,y+26,redact?'정보 가림':'정책상 차단',14,c)+label(288,y+47,i===1?'모델 미호출':redact?'지원 정책만':'원문 미전달',13,c,520));
     }).join('');
   }
   const core=names.map(([k,title,sub],i)=>{
     const x=98+186*i;
     return dim(stops(i),(i&&!(mask&&i===4)?edge([[x-107,125],[x-82,125]],green):'')+node(x,125,158,125,k,title,sub,...scheme(i)));
   }).join('');
   const policy=rect(193,14,554,193,'#f8fcf9','#cbdfd1',20)+badge(470,35,274,'AI Guardrails  ·  양방향 검사',white,green,15);
   const branch=(x,left)=>{
     const redact=mask&&!left,c=redact?purple:red;
     return dim(!left&&rejectIn,edge([[x,188],[x,244]],c,true)+label(x+16,226,redact?'가림 정책':'차단 정책',14,c,620,'start')+
       row(x-114,247,228,64,redact?'mask':'deny',left?'입력 차단':redact?'민감정보 가림':'출력 차단',left?'모델을 호출하지 않음':redact?'지원 정책에서만 적용':'원문을 전달하지 않음',c,redact?lilac:rose,redact?'#c2b5f4':'#f0b9c3'));
   };
   return policy+core+branch(284,true)+branch(656,false)+(mask?edge([[770,279],[842,279],[842,191]],purple):'');
 }
 const drawings={sslo,ltm,'ai-guardrails':guardrails};
 const height={sslo:450,ltm:486,'ai-guardrails':438};
 const renderDiagram=createArchitecture({equipment,rect,glyph,label,edge,badge,black,gray,white,line,green,blue,purple,red,mint,sky,lilac,rose});
 function visual(p,i){
   const data=p.brochure;
   return [false,true].map(small=>{
     const [w,h,svg,description]=data.layout?renderDiagram(p,i,small):
      [small?352:940,small?height[p.id]:328,drawings[p.id](i,small),data.modes[i][2]];
     const aria=data.layout?data.modes[i][0]+'. '+description+'. '+data.modes[i][1]:description;
     return `<svg class="map-${small?'small':'wide'}" viewBox="0 0 ${w} ${h}" role="img" aria-label="${esc(aria)}" xmlns="http://www.w3.org/2000/svg">${svg}</svg>`;
   }).join('');
 }
 function modeBar(p,i){
   return `<div class="map-buttons" role="group" aria-label="구성 시나리오">${p.brochure.modes.map(([title],idx)=>`<button data-mode="${idx}" aria-pressed="${i===idx}">${esc(title)}</button>`).join('')}</div>`;
 }
 function note(p,i){
   const [title,text]=p.brochure.modes[i];
   return `<strong>${esc(title)}</strong><span>${esc(text)}</span>`;
 }
 function frame(p,i,large=false){
   return `<div class="blueprint" data-mode-id="${i}">
    <div class="blueprint-head">${modeBar(p,i)}${large?'':`<button class="show-map" data-action="open-map" aria-label="개념도 크게 보기"><svg viewBox="0 0 24 24" width="17" height="17" aria-hidden="true">${glyph(12,12,'expand',22)}</svg>크게 보기</button>`}</div>
    <div class="map-window"><div class="map-graphics">${visual(p,i)}</div></div>
    ${p.id==='ltm'?'<div class="map-key"><span><i></i>신규 연결 예시</span><span><i></i>다른 정상 서버</span><span><i></i>장비 간 HA</span></div>':''}
    <div class="map-note" aria-live="polite">${note(p,i)}</div>
   </div>`;
 }
 function pqcLinks(p){
   const ext=(href,caption)=>`<a href="${esc(href)}" target="_blank" rel="noopener">${esc(caption)} ${icon('outside')}</a>`;
   if(p.id==='pqc'){
     const rows=p.brochure.versions.map(([version,name,help])=>`<div><dt>${esc(version)}</dt><dd><b>${esc(name)}</b><span>${esc(help)}</span></dd></div>`).join('');
     const products=p.brochure.related.map(([id,text,url])=>`<div>${ext('#product/'+id,byId.get(id).name)}<p>${esc(text)}</p>${ext(url,'지원 조건 확인')}</div>`).join('');
     return `<section class="pqc-scope"><h3>BIG-IP 버전별 키 교환 지원</h3><dl>${rows}</dl>
     <p>버전은 최초 지원 기준입니다. TLS 1.3을 켠 뒤에도 SSL 프로파일에서 허용하는 그룹과 실제로 협상된 그룹을 구분해 확인하세요.</p>
     <h3>제품별 적용 범위</h3><div class="pqc-grid">${products}</div></section>`;
   }
   const info=pqcById.get(p.id);
   if(!info)return '';
   return `<aside class="pqc-detail"><div><b>양자내성암호 · PQC</b><p>${esc(info.text)}</p></div><div>${ext('#product/pqc','PQC 개념도 보기')}${ext(info.url,'지원 조건 확인')}</div></aside>`;
 }
 function body(p,print=false){
   const data=p.brochure;
   const [top,main,tail]=data.headline;
   const selected=print?Number($('detail').querySelector('.blueprint')?.dataset.modeId||0):0;
   const tiles=(list)=>list.map(([k,title,text])=>`<li><svg viewBox="0 0 24 24" class="ic" aria-hidden="true">${glyph(12,12,k,23,'currentColor')}</svg><div><b>${esc(title)}</b><p>${esc(text)}</p></div></li>`).join('');
   return `<div class="brochure">
    <header class="b-hero">
      <div class="b-identity"><h2 id="detail-title">${esc(p.name)}</h2>${p.full!==p.name?' <span>'+esc(p.full)+'</span>':''}</div>
      <img src="mark.svg" alt="F5" width="68" height="64">
      <p class="b-headline">${esc(top)}<br><em>${esc(main)}</em>${esc(tail)}</p>
      <p class="b-deck">${esc(data.intro||p.summary)}</p>
    </header>
    <section class="b-drawing"><h3>${esc(data.mapTitle)}</h3>${frame(p,selected)}</section>
    <section class="b-sequence"><h3>${data.layout==="tls"?"전환 절차":data.portfolio?"구성 절차":"처리 순서"}</h3><ol>${data.steps.map(([title,text],idx)=>`<li><span>0${idx+1}</span><b>${esc(title)}</b><p>${esc(text)}</p></li>`).join('')}</ol></section>
    <section class="b-audience"><h3>이럴 때 사용합니다</h3><ul>${tiles(data.uses)}</ul></section>
    <section class="b-strengths"><h3>핵심 기능</h3><ul>${tiles(data.features)}</ul></section>
    <section class="b-check"><h3>설계와 검증</h3>
      <dl class="checks"><div><dt>${icon('layers')}설계 시 확인</dt><dd>${esc(data.design||p.check)}</dd></div>
      <div><dt>${icon('target')}PoC 검증</dt><dd>${esc(p.verify)}</dd></div></dl>
    </section>
    ${print?'':pqcLinks(p)}
    <div class="b-references"><a href="https://docs.f5.com/" target="_blank" rel="noopener">F5 공식 문서 ${icon('outside')}</a><a href="https://community.f5.com/c/articles/technical-articles/21" target="_blank" rel="noopener">DevCentral 기술 아티클 ${icon('outside')}</a><a href="${esc(p.guide)}" target="_blank" rel="noopener">${esc(data.manual)} ${icon('outside')}</a>${data.url?`<a href="${esc(data.url)}" target="_blank" rel="noopener">${esc(data.extra)} ${icon('outside')}</a>`:''}
    ${p.id==='pqc'?`<a href="#compare/ltm,xc-lb,nginx-plus" rel="noopener" target="_blank">LTM · XC · NGINX 적용 조건 비교 ${icon('outside')}</a>`:''}
    ${p.category==='xc'&&p.id!=='xc-overview'?`<a href="#product/xc-overview" rel="noopener" target="_blank">F5 XC 전체 소개 ${icon('outside')}</a>`:''}
    ${p.id==='xc-overview'?`<a href="#product/xc-waap" rel="noopener" target="_blank">XC WAAP 상세 보기 ${icon('outside')}</a>`:''}</div>
    <div class="b-bottom"><b>F5 Solution Hub</b><span>비공식 한국어 가이드 · 구성 예시</span></div>
   </div>`;
 }
 function openMap(p){
   const panel=$('map-viewer');
   panel.dataset.product=p.id;panel.dataset.cat=p.category;
   panel.innerHTML=`<div class="map-bar"><h2 id="map-title">${esc(p.name)} <span>개념도</span></h2>
     <div class="map-zoom"><button data-zoom="-1" aria-label="축소">−</button><button data-zoom="0" aria-label="기본 배율">100%</button><button data-zoom="1" aria-label="확대">+</button></div>
     <button data-action="close-map" class="circle" aria-label="개념도 닫기" autofocus>${icon('x')}</button></div>
     ${frame(p,Number($('detail').querySelector('.blueprint').dataset.modeId),true)}`;
   panel.showModal();
   zoom(0);
 }
 function zoom(delta){
   const panel=$('map-viewer'), graphics=panel.querySelector('.map-graphics');
   const scale=delta?Math.min(250,Math.max(75,Number(graphics.dataset.percent)+delta*25)):100;
   graphics.dataset.percent=scale;
   graphics.style.width=scale+'%';
   panel.querySelector('[data-zoom="0"]').textContent=scale+'%';
   panel.querySelector('[data-zoom="-1"]').disabled=scale<=75;
   panel.querySelector('[data-zoom="1"]').disabled=scale>=250;
 }
 function setMode(p,i){
   if(!Number.isInteger(i)||!p.brochure.modes[i])return;
   for(const panel of all('dialog[open] .blueprint')){
     panel.dataset.modeId=i;
     panel.querySelectorAll('[data-mode]').forEach(b=>b.setAttribute('aria-pressed',b.dataset.mode===String(i)));
     panel.querySelector('.map-graphics').innerHTML=visual(p,i);
     panel.querySelector('.map-note').innerHTML=note(p,i);
   }
 }
 return {body,openMap,zoom,setMode};
})();

'use strict';
const $ = id => document.getElementById(id);
const all = selector => Array.from(document.querySelectorAll(selector));
const {items, scenarios,overview} = JSON.parse($('dataset').textContent);
const byId = new Map(items.map(item => [item.id, item]));
byId.set(overview.id,overview);
const pqcById=new Map(byId.get('pqc').brochure.related.map(([id,text,url])=>[id,{text,url}]));
const families = {all:'전체',bigip:'BIG-IP',xc:'Distributed Cloud',nginx:'NGINX',ai:'AI 보안',platform:'플랫폼 · 관리'};
const paths = {
  user:'M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M4 21v-2a5 5 0 0 1 5-5h6a5 5 0 0 1 5 5v2',
  phone:'M7 2h10a1 1 0 0 1 1 1v18a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1M11 18h2M10 5h4',
  app:'M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2M2 9h20M5 6.5h.1M8 6.5h.1',
  db:'M3 6a9 4 0 1 0 18 0 9 4 0 0 0-18 0v12a9 4 0 0 0 18 0V6M3 12a9 4 0 0 0 18 0',
  network:'M9 2h6v6H9zM2 16h6v6H2zM16 16h6v6h-6zM12 8v4m-7 4v-4h14v4',
  file:'M6 2h8l5 5v15H5V2h1M13 2v6h6M9 12h6M9 16h5',
  terminal:'M3 4h18v16H3zM7 9l3 3-3 3M13 15h4',
  chart:'M3 3v18h18M8 16v-5m5 5V5m5 11V8',
  print:'M6 9V3h12v6M6 18H2v-7a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v7h-4M6 14h12v7H6zM17 11.5h1',
  search:'M17 17l5 5 M19 11a8 8 0 1 0-16 0 8 8 0 1 0 16 0',
  bookmark:'M6 3h12a1 1 0 0 1 1 1v17l-7-5-7 5V4a1 1 0 0 1 1-1z',
  outside:'M5 19 19 5M6 5h13v13',arrow:'M3 12h18m-7-7 7 7-7 7',back:'M21 12H3m7 7-7-7 7-7',
  down:'m6 9 6 6 6-6',up:'M12 21V3m-7 7 7-7 7 7',x:'M5 5l14 14M5 19 19 5',
  list:'M8 5h13M8 12h13M8 19h13M3 5h.3M3 12h.3M3 19h.3',
  grid:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  plus:'M12 4v16M4 12h16',check:'m4 12 5 5L20 6',link:'M10 13a5 5 0 0 0 7 0l3-3a5 5 0 1 0-7-7l-2 2M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 1 0 7 7l2-2',
  compare:'M3 5h7v14H3zM14 5h7v14h-7z',
  ltm:'M9.5 2.5h5v5h-5zM2 16.5h5v5H2zM17 16.5h5v5h-5zM12 7.5v4m-7.5 5v-3a2 2 0 0 1 2-2h11a2 2 0 0 1 2 2v3M12 11.5v9m-2-2 2 2 2-2',
  shield:'M12 2 3.5 5.5V11c0 5.3 3.7 9.1 8.5 11 4.8-1.9 8.5-5.7 8.5-11V5.5zM8 12l2.7 2.7L16 9.3',
  cloud:'M11 19H6.5a5 5 0 0 1-.9-9.9A7 7 0 0 1 19 8a4.6 4.6 0 0 1 3 6.8M16.5 11l-5 2v3c0 3 2 5 5 6 3-1 5-3 5-6v-3z',
  ai:'M12 2 3.5 5V11c0 5 3.7 9.1 8.5 11 4.8-1.9 8.5-6 8.5-11V5z M12 6.5q.8 4.3 5 5-4.2.7-5 5-.8-4.3-5-5 4.2-.7 5-5Z',
  neural:'M12 3q1 8 9 9-8 1-9 9-1-8-9-9 8-1 9-9ZM19 2v5m-2.5-2.5h5M5 17v5m-2.5-2.5h5',
  wafer:'M2 4h20v16H2zM2 9h20M2 15h20M9 4v5m6 0v6m-6 0v5',
  lock:'M6 10h12a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2ZM7 10V7a5 5 0 0 1 10 0v3M12 15v3',
  nginx:'M12 2 21 7v10l-9 5-9-5V7zM8.5 16V8l7 8V8',
  server:'M3 3h18v7H3zM3 14h18v7H3zM6 6.5h1m3 0h1M6 17.5h1m3 0h1',
  dns:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM2 12h20M12 2a16 16 0 0 1 0 20 16 16 0 0 1 0-20Z',
  code:'m7 7-5 5 5 5m10-10 5 5-5 5M14 4l-4 16',
  cube:'M12 2 3 7v10l9 5 9-5V7zM3 7l9 5 9-5m-9 5v10M7.5 4.5l9 5',
  activity:'M2 12h5l3-9 4 18 3-9h5',target:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM12 1v6M12 17v6M1 12h6m10 0h6M12 12h.2',
  layers:'m2 7 10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5'
};
const special={pqc:'lock',ltm:'ltm',awaf:'shield',afm:'wafer',apm:'lock',sslo:'lock',pem:'activity',dns:'dns',cgnat:'ltm',dhd:'shield',swg:'dns',ve:'cube',as3:'code',k8s:'cube',cis:'ltm',bigiq:'layers',insight:'activity',adsp:'layers','local-api':'code','xc-lb':'ltm','xc-dns':'dns','xc-dns-lb':'dns','xc-api-security':'code','xc-waf':'shield','xc-cdn':'dns','xc-synthetic-monitoring':'activity','nginx-waf':'shield','nginx-gateway':'ltm','nginx-ingress':'ltm','nginx-oss':'code','ai-red-team':'target','ai-gateway':'ltm','ai-guardrails':'ai'};
const icon = name => `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[name]}"/></svg>`;
const symbol = p => `<span class="symbol">${icon(special[p.id]||({xc:'cloud',bigip:'layers',nginx:'nginx',platform:'server',ai:'neural'})[p.category])}</span>`;
const esc = s => String(s).replace(/[&<>"']/g, ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[ch]);
all('i[data-icon]').forEach(i=>i.outerHTML=icon(i.dataset.icon));
function read(k,defaultValue){try{return JSON.parse(localStorage.getItem('f5hub:'+k))??defaultValue}catch{return defaultValue}}
function write(k,v){try{localStorage.setItem('f5hub:'+k,JSON.stringify(v));return true}catch{return false}}
const validIds = list => Array.isArray(list)?[...new Set(list.filter(id=>byId.has(id)&&id!==overview.id))]:[];
let saved=validIds(read('saved',[])), chosen=validIds(read('compare',[])).slice(0,3);
let view=read('view','grid')==='list'?'list':'grid';
let page='explore', category='all', limit=12, query='', referrer='', fromDialog=false;
let timer;
function notify(msg){
  clearTimeout(timer);
  const el=$('toast');el.textContent=msg;el.hidden=false;
  if($('detail').open){$('detail').append(el);el.className='toast'}
  timer=setTimeout(()=>el.hidden=true,2300);
}
function resetToast(){document.body.append($('toast'));$('toast').hidden=true;$('toast').className=''}
function source(p){return `<a class="btn primary" href="${esc(p.url)}" rel="noopener" target="_blank">공식 자료 ${icon('outside')}</a>`}
function saveBtn(p){return `<button class="save" data-save="${p.id}" aria-label="${esc(p.name)} 저장" aria-pressed="${saved.includes(p.id)}" title="저장함에 추가 또는 해제">${icon('bookmark')}</button>`}
const norm=s=>s.normalize('NFKC').toLowerCase().replace(/[\s·._\-/]/g,'');
const keywords=items.map(p=>norm([p.id,p.name,p.full,p.tagline,p.summary,...p.features,...p.tags,pqcById.has(p.id)?'PQC 양자내성암호 '+pqcById.get(p.id).text:'',...p.when,...p.details,...p.brochure.headline,p.brochure.mapTitle,...p.brochure.features.flatMap(a=>a.slice(1)),...p.brochure.modes.map(m=>m[0]),p.example,p.flowNote,families[p.category],p.category==='nginx'?'엔진엑스 ningx':''].join(' ')));
function card(p){
 return `<article class="card" data-cat="${p.category}">
  <div class="card-top">${symbol(p)}<span class="family">${families[p.category]}</span>${saveBtn(p)}</div>
  <div><h3><a href="#product/${p.id}">${esc(p.name)}</a></h3></div>
  <p>${esc(p.summary)}</p>
  <div class="card-foot"><button class="check" aria-label="${esc(p.name)} 비교" data-compare="${p.id}" aria-pressed="${chosen.includes(p.id)}">비교</button><span class="detail-link">개념도 ${icon('arrow')}</span></div>
 </article>`
}
function updateCounts(){
 $('save-count').textContent=saved.length;$('save-count').hidden=!saved.length;
 $('compare-count').textContent=chosen.length;$('compare-count').hidden=!chosen.length;
 all('[data-save]').forEach(b=>b.setAttribute('aria-pressed',saved.includes(b.dataset.save)));
 all('[data-compare]').forEach(b=>{
   const selected=chosen.includes(b.dataset.compare);
   b.setAttribute('aria-pressed',selected);
   if(b.classList.contains('btn'))b.innerHTML=icon(selected?'check':'plus')+(selected?'비교 해제':'비교 추가')
 });
 $('tray').hidden=!chosen.length||page==='compare'||page==='cases';
 $('tray').innerHTML=`<div class="tray-info"><strong>비교 선택 ${chosen.length} / 3</strong>${chosen.map(id=>`<button data-compare="${id}" aria-label="${esc(byId.get(id).name)} 비교 해제">${esc(byId.get(id).name)} ${icon('x')}</button>`).join('')}</div><a class="btn primary" href="#compare">비교하기 ${icon('arrow')}</a>`
}
function catalog(){
 const favorites=page==='saved';
 const tokens=query.trim().split(/\s+/).map(norm).filter(Boolean);
 const results=items.filter((p,i)=>(!favorites||saved.includes(p.id))&&tokens.every(t=>keywords[i].includes(t)));
 const oldScroll=$('filters').scrollLeft;
 $('filters').innerHTML=Object.entries(families).map(([id,label])=>{
   const count=results.filter(p=>id==='all'||p.category===id).length;
   return `<button data-filter="${id}" data-cat="${id}" aria-pressed="${category===id}">${id==='all'?'':'<span class="dot"></span>'}${label}<small>${count}</small></button>`
 }).join('');
 $('filters').scrollLeft=oldScroll;
 const filtered=results.filter(p=>category==='all'||p.category===category);
 const cmp=(a,b)=>a.name.localeCompare(b.name,'en');
 if($('sort').value==='standard'&&tokens.some(t=>['pqc','양자','양자내성','양자내성암호','mlkem','x25519mlkem768'].includes(t)))filtered.sort((a,b)=>Number(b.id==='pqc')-Number(a.id==='pqc'));
 if($('sort').value==='name')filtered.sort(cmp);
 if($('sort').value==='family')filtered.sort((a,b)=>Object.keys(families).indexOf(a.category)-Object.keys(families).indexOf(b.category)||cmp(a,b));
 const title=favorites?'저장한 솔루션':tokens.length?`‘${esc(query.trim())}’ 검색 결과`:category==='all'?'전체 솔루션':families[category];
 $('heading').innerHTML=title+`<span>${filtered.length}</span>`;
 $('xc-intro').hidden=favorites||!(category==='xc'||(tokens.length&&['xc','f5xc','distributedcloud'].includes(norm(query))));
 $('clear').hidden=!query;$('key').hidden=!!query;
 $('products').className='products '+view;
 $('products').innerHTML=filtered.slice(0,limit).map(card).join('')||empty(favorites&&!saved.length);
 $('more-row').hidden=limit>=filtered.length;
 $('more').innerHTML=`더 보기 (${Math.min(limit,filtered.length)} / ${filtered.length}) ${icon('down')}`;
 all('[data-view]').forEach(b=>b.setAttribute('aria-pressed',b.dataset.view===view));
 updateCounts();
}
function empty(noSaved){
 return `<div class="empty"><h3>${noSaved?'아직 저장한 솔루션이 없습니다':'조건에 맞는 솔루션이 없습니다'}</h3><p>${noSaved?'카드 오른쪽 상단의 책갈피를 누르면 이 브라우저에 저장됩니다.':'검색어를 바꾸거나 제품군 선택을 초기화해 보세요.'}</p><button class="btn" data-action="reset">${noSaved?'솔루션 탐색으로 이동':'필터 초기화'}</button></div>`
}
const flowKinds = {
 traffic:'서비스 트래픽',dns:'DNS 조회',control:'관리·제어',observe:'수집·분석',
 test:'테스트',inspect:'보안 검사',deploy:'배포 구조',ops:'운영 절차'
};
function diagram(p){
 const lane = ({nodes,kind,links,focus})=>{
   const desc=nodes.map(([,name],i)=>i?links[i-1]+' → '+name:name).join(' → ');
   const cells=nodes.map(([glyph,label],i)=>{
     const arrow=i?`<div class="flow-arrow"><span>${esc(links[i-1])}</span><i></i></div>`:'';
     return arrow+`<div class="flow-node${i===focus?' focal':''}">${icon(glyph)}<b>${esc(label)}</b></div>`;
   }).join('');
   return `<div class="lane" data-kind="${kind}" role="img" aria-label="${flowKinds[kind]} 경로. ${esc(desc)}">
     <span class="lane-key">${flowKinds[kind]}</span>
     <div class="flow-track nodes-${nodes.length}">${cells}</div>
   </div>`;
 };
 return `<figure class="architecture">
   <div class="flow-canvas">${p.flows.map(lane).join('')}</div>
   <figcaption>${esc(p.flowNote)}</figcaption>
 </figure>`;
}
function list(values){return `<ul>${values.map(s=>`<li>${esc(s)}</li>`).join('')}</ul>`}
function openDetail(p,mode=0){
 const dialog=$('detail');
 resetToast();
 dialog.dataset.cat=p.category;
 dialog.dataset.layout='guide';
 dialog.dataset.product=p.id;
 dialog.innerHTML=`<div class="d-top"><span class="family"><span class="dot"></span>${families[p.category]}</span>
 <button class="d-print" data-action="print" aria-label="인쇄 또는 PDF 저장" title="인쇄 또는 PDF 저장">${icon('print')}<span>인쇄 / PDF</span></button>
 ${p===overview?'':saveBtn(p)}<button class="circle" data-action="close" aria-label="닫기" autofocus>${icon('x')}</button></div>
 ${Brochure.body(p)}
 <div class="actions"><button class="btn" data-action="copy" aria-label="링크 복사">${icon('link')}<span>링크 복사</span></button>
 ${p===overview?'':`<button class="btn" data-compare="${p.id}">비교 추가</button>`}${source(p)}</div>`;
 dialog.showModal();dialog.scrollTop=0;
 if(mode>0&&p.brochure.modes[mode])Brochure.setMode(p,mode);
 updateCounts();
 document.title=p.name+' | F5 Solution Hub';
}
// A normal-flow copy avoids clipping a scrollable top-layer dialog when printing.
window.addEventListener('beforeprint',()=>{
 const dialog=$('detail');
 if(!dialog.open||$('print-sheet'))return;
 const p=byId.get(dialog.dataset.product);
 const sheet=document.createElement('article');
 sheet.id='print-sheet';sheet.dataset.cat=p.category;sheet.dataset.product=p.id;
 sheet.innerHTML=Brochure.body(p,true).replace(' id="detail-title"','');
 document.body.append(sheet);
});
window.addEventListener('afterprint',()=>$('print-sheet')?.remove());
function intro(title,desc){return `<div class="intro"><a class="back" href="#explore">${icon('back')} 솔루션 탐색</a><h1>${title}</h1><p>${desc}</p></div>`}
function cases(){
 $('page').innerHTML=intro('도입 시나리오','업무별 요구사항에 맞춰 여러 솔루션을 조합한 가상 설계 예시입니다.')+`<div class="case-grid">${scenarios.map((s,i)=>`<article class="scenario"><div class="kicker">${esc(s.sector)}</div><h2>${esc(s.title)}</h2><p>${esc(s.goal)}</p>
 <ol>${s.steps.map(([id,step])=>`<li><a href="#product/${id}">${esc(byId.get(id).name)} ${icon('outside')}</a><p>${esc(step)}</p></li>`).join('')}</ol><p class="tip"><b>검토 포인트</b>${esc(s.note)}</p>
 <button class="btn" data-scenario="${i}">구성 솔루션 비교 ${icon('arrow')}</button></article>`).join('')}</div>`;
}
function compare(){
 const selected=chosen.map(id=>byId.get(id));
 const pqc=selected.some(p=>p.id==='pqc')||(selected.length>=2&&selected.every(p=>pqcById.has(p.id)));
 const rows=[
  ['솔루션',p=>`<div data-cat="${p.category}"><span class="family">${families[p.category]}</span><div class="compare-item"><a href="#product/${p.id}">${esc(p.name)}</a><button class="circle" aria-label="${esc(p.name)} 제외" data-compare="${p.id}">${icon('x')}</button></div></div>`],
  ['도입 목적',p=>esc(p.tagline)],['주요 역할',p=>esc(p.summary)],['적용 상황',p=>list(p.when)],
  ['개념도',p=>`<div class="mini-flow" data-cat="${p.category}">${diagram(p)}</div>`],
  ['핵심 기능',p=>list(p.features)],['적용 사례',p=>esc(p.example)],
  ...(pqc?[['양자내성암호',p=>esc(p.id==='pqc'?p.flowNote:pqcById.get(p.id)?.text||'이 가이드에 별도 설명이 없습니다.')]]:[]),
  ['설계 시 확인',p=>esc(p.check)],
  ['PoC 검증',p=>esc(p.verify)],['출처',source]
 ];
 $('page').innerHTML=intro('솔루션 비교','제품군에 관계없이 최대 3개까지 선택해 기능과 설계 조건을 비교하세요.')+`
 <div class="board"><strong>선택 ${chosen.length} / 3</strong>
 <label class="picker"><select id="pick" aria-label="비교할 솔루션 추가" ${chosen.length>=3?'disabled':''}><option value="">${chosen.length>=3?'비교할 제품을 바꾸려면 기존 선택을 해제하세요':'비교할 솔루션 추가'}</option>${Object.entries(families).slice(1).map(([key,name])=>`<optgroup label="${name}">${items.filter(p=>p.category===key&&!chosen.includes(p.id)).map(p=>`<option value="${p.id}">${esc(p.name)}</option>`).join('')}</optgroup>`).join('')}</select>${icon('down')}</label>
 ${chosen.length?`<button class="btn" data-action="clear">초기화</button><button class="btn" data-action="share">${icon('link')} 링크 복사</button><button class="btn dark" data-action="print">인쇄</button>`:''}</div>
 ${chosen.length?`<div class="compare-box"><table aria-label="선택한 솔루션 비교" style="min-width:${chosen.length*235+92}px"><tbody>${rows.map(([label,render])=>`<tr><th scope="row">${label}</th>${selected.map(p=>`<td>${render(p)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`:`<div class="empty"><h3>비교할 솔루션을 선택하세요</h3><p>목록에서 직접 선택하거나 아래 비교 예시로 시작할 수 있습니다.</p><div class="related" style="justify-content:center"><a class="btn" href="#compare/awaf,xc-waf,nginx-waf">WAF 배포 방식 비교</a><a class="btn" href="#compare/ltm,xc-lb,nginx-plus">PQC 적용 조건 비교</a><a class="btn" href="#compare/local-api,xc-api-security">API 보안 비교</a><a class="btn" href="#compare/ai-guardrails,ai-red-team">AI 보안 비교</a></div></div>`}`;
 $('pick').onchange=e=>{if(e.target.value)toggleCompare(e.target.value)};
 updateCounts();
}
function syncCompareURL(){
 history.replaceState(null,'',chosen.length?'#compare/'+chosen.join(','):'#compare');
}
function toggleCompare(id){
 if(chosen.includes(id))chosen=chosen.filter(v=>v!==id);
 else if(chosen.length===3)return notify('비교는 최대 3개까지 가능합니다.');
 else chosen.push(id);
 write('compare',chosen);
 if(page==='compare'&&!$('detail').open){
   syncCompareURL();compare();
 } else updateCounts();
}
function closeDetail(){
 if(fromDialog){history.back();return}
 history.replaceState(null,'',referrer||'#explore');route();
}
function route(){
 if($('map-viewer').open)$('map-viewer').close();
 const [path,params,scenario] = location.hash.slice(1).split('/');
 if(path==='main'&&$('detail').open){resetToast();$('detail').close()}
 if(path==='main')return;
 if(path==='product'&&byId.has(params)){
   if(!$('products').children.length && page==='explore'){
     document.querySelector('[data-page="explore"]').setAttribute('aria-current','page');catalog();
   }
   openDetail(byId.get(params),Number(scenario)-1);return;
 }
 const closing=$('detail').open;
 if(closing){resetToast();$('detail').close();fromDialog=false}
 page=['cases','saved','compare'].includes(path)?path:'explore';
 if(page==='compare'&&params&&!closing){
   chosen=validIds(params.split(',')).slice(0,3);write('compare',chosen);
 }
 if(page==='compare')syncCompareURL();
 document.title=({explore:'F5 솔루션 가이드',cases:'도입 시나리오',saved:'저장함',compare:'솔루션 비교'})[page]+' | F5 Solution Hub';
 const browsing=page==='explore'||page==='saved';
 $('hero').hidden=page!=='explore';$('catalog').hidden=!browsing;$('page').hidden=browsing;
 all('[data-page]').forEach(el=>el.dataset.page===page?el.setAttribute('aria-current','page'):el.removeAttribute('aria-current'));
 if(!closing){category='all';limit=12;query='';$('q').value='';$('filters').scrollLeft=0}
 if(browsing)catalog();else if(page==='cases')cases();else compare();
 updateCounts();
 if(!closing)window.scrollTo(0,0);
 if(closing && referrerEl){
   const target=all('a[href^="#product/"]').find(el=>el.href===referrerEl.href && el.getClientRects().length);
   target?.focus({preventScroll:true});
 }
}
let referrerEl;
function search(s){query=s;if($('q').value!==s)$('q').value=s;category='all';$('filters').scrollLeft=0;limit=12;catalog()}
function jump(){ $('filter-row').scrollIntoView({block:'start'});$('heading').focus({preventScroll:true}) }
async function copy(url){
 try{await navigator.clipboard.writeText(url);notify('링크를 복사했습니다.')}
 catch{prompt('링크를 복사하세요.',url)}
}
document.addEventListener('click',e=>{
 const el=e.target.closest('a,button');if(!el)return;
 if(el.matches('a[href^="#product/"]')&&!el.target){referrer=location.hash||'#explore';referrerEl=el;fromDialog=true}
 if(el.matches('a[href="#explore"]')&&page==='explore'&&!$('detail').open){e.preventDefault();search('');window.scrollTo(0,0)}
 const d=el.dataset;
 if(d.mode!==undefined){
   const product=byId.get($('detail').dataset.product), i=Number(d.mode);
   Brochure.setMode(product,i);
   history.replaceState(null,'','#product/'+product.id+(i?'/'+(i+1):''));
 }
 if(d.zoom!==undefined)Brochure.zoom(Number(d.zoom));
 if(d.filter){
   category=d.filter;limit=12;catalog();
   const active=document.querySelector('[data-filter][aria-pressed=true]');
   active.focus({preventScroll:true});
   if(innerWidth<=940)active.scrollIntoView({block:'nearest',inline:'nearest'});
 }
 if(d.view){view=d.view;write('view',view);catalog()}
 if(d.save){
   const id=d.save,present=saved.includes(id);
   saved=present?saved.filter(v=>v!==id):saved.concat(id);
   const persistent=write('saved',saved);
   if(page==='saved'&&!$('detail').open)catalog();else updateCounts();
   notify((present?'저장함에서 삭제했습니다.':'저장함에 추가했습니다.')+(persistent?'':' 이 창에서만 유지됩니다.'));
 }
 if(d.compare)toggleCompare(d.compare);
 if(d.scenario!==undefined)location.hash='compare/'+scenarios[Number(d.scenario)].steps.map(([id])=>id).join(',');
 if(el.closest('.quick')){search(el.textContent);jump()}
 switch(d.action){
   case 'top':window.scrollTo({top:0,behavior:'smooth'});break;
   case 'reset':if(page==='saved'&&!saved.length)location.hash='explore';else search('');break;
   case 'close':closeDetail();break;
   case 'copy':copy(location.href);break;
   case 'share':copy(location.href.split('#')[0]+'#compare/'+chosen.join(','));break;
   case 'clear':chosen=[];write('compare',[]);syncCompareURL();compare();break;
   case 'open-map':Brochure.openMap(byId.get($('detail').dataset.product));break;
   case 'close-map':$('map-viewer').close();break;
   case 'print':window.print();break;
 }
});
$('detail').addEventListener('cancel',e=>{e.preventDefault();closeDetail()});
$('detail').addEventListener('click',e=>{
 const box=$('detail').getBoundingClientRect();
 if(e.target===$('detail')&&(e.clientX<box.left||e.clientX>box.right||e.clientY<box.top||e.clientY>box.bottom))closeDetail()
});
$('q').oninput=e=>search(e.target.value);
$('search').onsubmit=e=>{e.preventDefault();jump()};
$('clear').onclick=()=>{search('');$('q').focus()};
$('sort').onchange=catalog;
$('more').onclick=()=>{let first=limit;limit+=12;catalog();all('.card h3 a')[first]?.focus({preventScroll:true})};
document.addEventListener('keydown',e=>{
 if(e.key==='/'&&!e.ctrlKey&&!e.metaKey&&page==='explore'&&!$('detail').open&&document.activeElement!==$('q')){
   e.preventDefault();$('q').focus()
 }
});
window.addEventListener('hashchange',route);
route();
