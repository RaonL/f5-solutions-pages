'use strict';
// Every view is built from directed links. The mobile view reuses the same
// endpoints and labels, grouping return traffic with the corresponding request.
function createArchitecture({rect,label,glyph}){
 const ink='#162b43',gray='#50637a',blue='#155a9b',red='#ba1535',white='#fff',muted='#8696a7',control='#60509b',green='#06714c';
 const palette={bigip:red,xc:'#087246',nginx:'#007449',ai:'#5a3eac',platform:'#234795'};
 const units=t=>Array.from(t).reduce((n,c)=>n+(/[ -~]/.test(c)?(/[ijltI1 .,:|]/.test(c) ? .36:/[mwWM@]/.test(c) ? .94:/[A-Z]/.test(c)?.72:.59):1),0);
 const fit=(x,y,t,size,c,w,max,anchor='middle')=>label(x,y,t,Math.min(size,max/Math.max(1,units(t))).toFixed(2),c,w,anchor);
 const group=(x,y,s,body)=>'<g transform="translate('+x+' '+y+') scale('+s+')">'+body+'</g>';
 const path=(d,f,c='none',sw=1.5)=>'<path d="'+d+'" fill="'+f+'" stroke="'+c+'" stroke-linejoin="round" stroke-width="'+sw+'"/>';
 const dot=(x,y,r,c)=>'<circle cx="'+x+'" cy="'+y+'" r="'+r+'" fill="'+c+'"/>';
 const repeat=(n,f)=>Array.from({length:n},(_,i)=>f(i)).join('');
 const block=(x,y,w,h,c,r=2)=>rect(x,y,w,h,c,'none',r);
 const shade='#e4edf6',navy='#203b56',steel='#87a0b9';
 // Devices use a shared baseline. Prefixes denote an appliance, cloud service or workload.
 function symbol(k,c){
   const code=k.slice(1);
   if(k[0]==='@'){
     const f5=!/NGINX|NIM|Agent|Ingress/.test(code);
     return rect(-51,-30,102,61,white,navy,10,2)+
       block(-43,-21,f5?62:86,22,c,4)+fit(f5?-12:0,-5,code,15,white,750,f5?55:78)+
       (f5?dot(33,-11,11.8,'#cc1032')+label(33,-7,'F5',12,white,790):'')+
       block(-43,8,86,15,navy,3)+repeat(6,j=>block(-37+9*j,12,6,6,'#aec3d6',1))+
       dot(25,15.5,2.2,'#65e6b6')+dot(33,15.5,2.2,'#65e6b6');
   }
   if(k[0]==='~')return path('M-33 23C-59 22 -59 -13 -34 -14C-25 -45 18 -41 24 -18C52 -23 64 21 34 23Z',white,c,2.3)+
     fit(0,9,code,16,c,760,78);
   if(k[0]==='#')return path('M-33 -14L0 -31 33 -14 33 17 0 32 -33 17Z',white,navy,1.7)+
     path('M-32 -14L0 -29 32 -14 0 1Z',shade)+path('M0 2L32 -13V16L0 30Z',c)+
     path('M-33 -14L0 2 33 -14M0 2V31','none',navy,1.5)+fit(-16,12,code,11,ink,740,25);
   if(k==='pc'||k==='admin'||k==='screen'){
     return rect(-35,-26,70,45,white,navy,4,2)+block(-30,-21,60,34,'#eaf3fb')+
       (k==='screen'?path('M-27 -1H-17L-11 -13 -3 6 4 -5 9 0H26','none',c,2.5):glyph(0,-4,k==='pc'?'user':'monitor',28,c))+
       path('M-35 19H35L44 26H-44Z',shade,navy,1.8)+block(-11,20,22,3,steel);
   }
   if(k==='mobile')return rect(-17,-30,34,60,white,navy,5,2)+block(-13,-23,26,44,'#e8f1fb')+glyph(0,-1,'app',22,c)+dot(0,25.5,1.9,navy);
   if(k==='srv'||k==='dns'||k==='rack')return path('M-23 -22L-11 -31H24V19L12 29H-23Z',white,navy,1.8)+
     path('M-22 -22L-11 -30H23L12 -22Z',shade)+path('M12 -22L23 -30V19L12 28Z',steel)+
     path('M-23 -22H12L24 -31M12 -22V29','none',navy,1.5)+
     (k==='dns'?label(-5,-4,'DNS',12,c,780):repeat(k==='rack'?4:2,j=>block(-17,-15+8*j,23,4,j===0?c:steel,1)))+
     dot(-14,20,2.2,c)+block(-8,18,13,3.5,shade);
   if(k==='db')return path('M-25 -20Q0 -36 25 -20V20Q0 36 -25 20Z',white,navy,2)+path('M-25 -20Q0 -36 25 -20Q0 -4 -25 -20Z',shade,navy,1.5)+path('M-25 -7Q0 9 25 -7M-25 6Q0 22 25 6','none',c,2);
   if(k==='net')return dot(0,0,28,white)+
     '<circle r="27" fill="none" stroke="'+navy+'" stroke-width="2"/>'+
     path('M-27 0H27M-23 -14H23M-23 14H23M0 -27C-17 -20 -17 20 0 27C17 20 17 -20 0 -27Z','none',c,1.8);
   if(k==='fw')return rect(-31,-22,62,44,white,navy,3,2)+path('M-31 -8H31M-31 7H31M-10 -22V-8M10 -22V-8M0 -8V7M-10 7V22M10 7V22','none',c,2.4);
   if(k==='file')return path('M-21 -29H7L22 -14V29H-21Z',white,navy,2)+path('M7 -29V-14H22',shade,navy)+path('M-13 -3H13M-13 6H13M-13 15H4','none',c,2.4);
   return glyph(0,0,k,54,c);
 }
 function arrow(points,c,dashed=false){
   const [x,y]=points.at(-1),[a,b]=points.at(-2),r=Math.atan2(y-b,x-a),u=Math.cos(r),v=Math.sin(r);
   const end=[x-7*u,y-7*v];
   return '<polyline points="'+[...points.slice(0,-1),end].join(' ')+'" fill="none" stroke="'+c+'" stroke-linejoin="round" stroke-width="2.2"'+(dashed?' stroke-dasharray="6 5"':'')+'/>'+
     path('M'+x+' '+y+'l'+(-11*u-4.8*v)+' '+(-11*v+4.8*u)+' '+(9.6*v)+' '+(-9.6*u)+'Z',c);
 }
 function tag(x,y,str,c,max=250,angle=0,size=15){
   if(!str)return '';
   const at=str.indexOf(' '),key=at>0&&at<=2?str.slice(0,at):'';
   const num=/^([0-9]+[ab]?|[A-Z][12]?)$/.test(key)?key:'';
   const t=num?str.slice(at+1):str,pad=num?27:0,sz=Math.min(size,(max-pad)/units(t));
   const w=units(t)*sz+pad;
   return '<g transform="translate('+x+' '+y+') rotate('+angle+')">'+
     block(-w/2-3,-11,w+6,22,white,4)+
     (num?dot(10-w/2,0,10,c)+label(10-w/2,4,num,num.length===1?13:11,white,760):'')+
     label(pad/2,sz*.34,t,sz.toFixed(2),ink,610)+'</g>';
 }
 function draw(p,i,compact=false){
   const d=p.brochure,id=p.id,mode=d.modes[i],cfg=mode[2];
   const tone=({adsp:green,pqc:green,'ai-guardrails':green})[id]||palette[p.category];
   const rear=tone==='#234795'?green:tone;
   const nodes={},links=[];
   let zones='',wires='',stamps='',extras='',height=380;
   function area(x,y,w,h,title,c=blue,cx=x+w/2){
     zones+=rect(x,y,w,h,white,c,5,1.3).replace('stroke-width','stroke-opacity=".65" stroke-width');
     const tw=Math.min(w-23,units(title)*17+26);
     zones+=block(cx-tw/2,y-14,tw,27,white)+fit(cx,y+6,title,17,c,730,tw-12);
   }
   function put(id,x,y,[k,name,sub='',state=''],c=tone){
     const rx=k[0]==='@'||k[0]==='~'?59:k==='pc'||k==='admin'||k==='screen'?51:k[0]==='#'?42:k==='mobile'?26:36;
     nodes[id]={id,x,y,k,name,sub,state,c,rx};
   }
   function device(n,small=false){
     const {k,name,sub,state,c}=n,off=state==='off',bad=state==='bad',color=bad?red:off?muted:c;
     const scale=small ? .62 : 1, max=small?101:188;
     const cover=!small&&n.x===500&&['ltm','pqc','xc-cdn','nginx-oss'].includes(id)?block(-18,-34,36,113,white):'';
     const short=t=>small?({
       'BIG-IP Advanced WAF':'BIG-IP AWAF','BIG-IP A  ·  Active':'A · Active','BIG-IP B  ·  Active':'B · Active','BIG-IP B  ·  Standby':'B · Standby','BIG-IP LTM + WAF':'LTM + WAF',
       'WAF · API · Bot · DDoS':'XC WAAP','F5 Distributed Cloud':'F5 XC','WEB 01  ·  점검 실패':'WEB 01 장애',
       '검사 결과에 따라 처리':'검사 결과 적용','SSL Orchestrator':'BIG-IP SSLO','F5 DoS for NGINX':'NGINX DoS','F5 WAF for NGINX':'NGINX WAF',
       'DNS · GSLB · API':'DNS · API','Kubernetes · SaaS':'K8s · SaaS'
     }[t]||t):t;
     return group(n.x,n.y,1,cover+'<g'+(off?' opacity=".48"':'')+'>'+group(0,0,scale,symbol(k,color))+'</g>'+
       (bad?dot(n.rx*scale-8,-23*scale,10,red)+path('M'+(n.rx*scale-12)+' '+(-23*scale-4)+'l8 8m0 -8l-8 8','none',white,2):'')+
       fit(0,small?37:53,short(name),small?13:16,bad?red:off?gray:ink,720,max)+
       (sub?fit(0,small?53:73,short(sub),small?12:14,bad?red:gray,510,max):''));
   }
   function wire(a,b,t,c,points,xy,dash=false){
     links.push({a,b,t,c,dash});
     wires+=arrow(points,c,dash);
     if(t)stamps+=tag(xy[0],xy[1],t,c,xy[2],xy[3]);
   }
   // Separate the two directions and align each caption with its own line.
   function spreadFork(a,b,offset){return (a==='d0'&&offset>0)||(b==='d1'&&offset<0)}
   function line(a,b,t,c=blue,offset=0,dash=false){
     const A=nodes[a],B=nodes[b],reverse=B.x<A.x,L=reverse?B:A,R=reverse?A:B;
     const angle=Math.atan2(R.y-L.y,R.x-L.x),co=Math.cos(angle),si=Math.sin(angle);
     const x1=L.x+L.rx+4,x2=R.x-R.rx-4;
     const forkStart=L.id==='mid'&&R.x===859;
     const y1=forkStart?L.y+(R.id==='d0'?-15:15)+offset*.68:L.y+(x1-L.x)*Math.tan(angle)+offset;
     const y2=R.y-(R.x-x2)*Math.tan(angle)+offset;
     const dy=offset>0?17:-17;
     const slide=forkStart&&spreadFork(a,b,offset)?58:0;
     const pts=[[x1,y1],[x2,y2]];
     if(x2-x1<38)throw Error('Invalid link '+id+' '+a+' '+b);
     wire(a,b,t,c,reverse?pts.reverse():pts,[(x1+x2)/2-dy*si+slide,(y1+y2)/2+dy*co+slide*Math.tan(angle),(x2-x1)/co-12,angle*180/Math.PI],dash);
   }
   function pair(a,b,q,r,c=blue,dash=false){
     if(q&&r){line(a,b,q,c,-16,dash);line(b,a,r,c,16,dash)}
     else if(q)line(a,b,q,c,0,dash);
     else if(r)line(b,a,r,c,0,dash);
   }
   function note(x,y,t,c=gray,w=850){extras+=fit(x,y,t,15,c,570,w)}
   const second=i===1,third=i===2;
   const [a,b]=[cfg.route!=='b'&&cfg.route!=='bottom',cfg.route!=='a'&&cfg.route!=='top'];
   const N=(d.nodes||[]).map((n,j)=>cfg.patch?.[j]||n);
   const item=(j,k,state='')=>[k,N[j][1],N[j][2],state];
   
   function traffic(L,M,R,req,fwd,resp,back,options={}){
     const {cut=false}=options,y=103;
     put('client',113,y,L,blue);put('mid',500,y,M);put('origin',887,y,R,rear);
     if(cut){
       line('client','mid',req,blue,-16);
       line('mid','client',back,red,20);
     }else{
       pair('client','mid',req,back);
       pair('mid','origin',fwd,resp,rear);
     }
   }
   function planes(title,bottom){
     height=440;area(14,26,972,177,title,blue);area(14,252,972,172,bottom,rear,id==='local-api'?211:managers[id]||policies[id]?772:500);
   }
   function bridge(t,down=false,x=500,c=control){
     const points=[[x,184],[x,295]];
     wire(down?'mid':'hub',down?'hub':'mid',t,c,down?points:points.reverse(),[x+111,226,192],true);
   }
   function equipmentPair(name,center,left,right){
     height=333;area(14,28,477,276,left,blue);area(509,28,477,276,right,rear);
     put('mid',500,148,center);zones+=block(484,252,32,37,white);note(500,278,name,gray,770);
   }

   function ltm(){
     height=461;
     area(14,27,477,413,'클라이언트 구간  ·  Client SSL');
     area(509,27,477,413,'서버 구간  ·  Server SSL + SNAT',rear);
     const y=third?309:177,chosen=second?2:third?3:1;
     put('user',109,y,['pc','웹 브라우저','198.51.100.25'],blue);
     put('vip',500,y,['@LTM','BIG-IP '+(third?'B':'A')+'  ·  Active','VIP 192.0.2.10:443']);
     put('peer',500,third?89:350,['@LTM',third?'BIG-IP A  ·  장애':'BIG-IP B  ·  Standby',third?'VIP 인계 완료':'트래픽 그룹 대기',third?'bad':'off']);
     for(let j=1;j<=3;j++){
       const down=second&&j===1;
       put('s'+j,874,80+(j-1)*131,['srv','WEB 0'+j+(down?'  ·  점검 실패':chosen===j?'  ·  선택':''),'10.0.0.'+(10+j)+':443',down?'bad':'']);
     }
     pair('user','vip','1 TCP / TLS → VIP:443','4 TLS 응답');
     pair('vip','s'+chosen,'2 SNAT 10.0.0.5 → 서버','3 서버 응답',rear);
     if(third)wire('peer','vip','A 트래픽 그룹 절체',control,[[500,171],[500,268]],[607,217,185],true);
     else wire('vip','peer','A HA 상태 확인',control,[[500,258],[500,309]],[596,284,160],true);
     if(second)wire('vip','s1','B 모니터 실패',red,[[563,142],[828,80]],[687,92,200,-13],true);
     note(212,third?107:368,third?'접속 주소는 그대로 유지':'표준 가상 서버  ·  풀 프록시',blue,325);
     note(212,third?132:393,third?'새 연결은 B가 처리':'두 TCP 연결에서 TLS를 각각 협상',gray,328);
   }
   function dns(){
     height=473;
     put('user',85,263,['pc','클라이언트'],blue);
     put('ldns',296,263,['dns','재귀 DNS','캐시 미적중'],blue);
     put('auth',417,75,['dns','권한 DNS','example.com'],blue);
     put('dns',625,263,['@DNS','BIG-IP DNS','Wide IP']);
     put('dc1',882,91,['@LTM','주 센터 VIP',second?'상태 점검 실패':'192.0.2.10',second?'bad':'']);
     put('dc2',882,338,['@LTM','복구 센터 VIP','192.0.2.20']);
     // The parent authority is outside the delegated child zone.
     area(15,28,498,425,'상위 영역  ·  example.com');
     area(533,28,451,425,'위임 영역  ·  gslb.example.com',rear);
     pair('user','ldns','1 www 질의','6 VIP 응답');
     wire('ldns','auth','2 www.example.com',blue,[[271,230],[271,69],[380,69]],[167,129,199]);
     wire('auth','ldns','3 CNAME 응답',blue,[[380,93],[318,93],[318,230]],[408,193,156]);
     pair('ldns','dns','4 www.gslb 질의','5 '+(second?'192.0.2.20':'192.0.2.10'),rear);
     wire('dns','dc1','A iQuery',second?red:control,[[681,241],[822,101]],[738,157,135,-44.8],true);
     wire('dns','dc2','B iQuery',control,[[681,281],[822,338]],[764,289,147,22],true);
     note(264,388,'www.example.com',blue,389);
     note(264,415,'CNAME  →  www.gslb.example.com',ink,425);
     note(666,407,second?'복구 센터 주소 선택':'주 센터 주소 선택',rear,222);
   }
   function localApi(){
     planes('인라인  ·  API 요청과 응답','별도 관리망  ·  API 수집과 정책 연동');
     traffic(['mobile','모바일 앱',second?'차단 대상':'HTTPS'],['@AWAF','BIG-IP '+(second?'WAF':'LTM + WAF'),second?'정책 적용':'로깅 iRule'],
       ['srv','API 서버',second?'요청 미도달':'정상 처리',second?'off':''],'1 API 호출','2 허용 요청','3 API 응답',second?'2 차단 응답':'4 응답 전달',{cut:second});
     put('hub',500,336,['@API LE','API Security LE','수집기 · 분석 엔진']);
     put('op',882,336,['admin','보안 담당자','관리 콘솔'],blue);
     put('inv',113,336,['db','API 인벤토리','경로 · 메서드'],control);
     wire('mid','hub','A 메타데이터  ·  TCP 6514',blue,[[454,181],[454,298]],[321,226,235],true);
     line('hub','inv','B API 분류',control,0,true);
     if(second){
       line('op','hub','C 차단 정책 지정',control,0,true);
       wire('hub','mid','D iControl REST  ·  TCP 443',rear,[[546,298],[546,181]],[688,226,252],true);
     }else pair('op','hub','C 목록 조회','D 발견 결과',control,true);
   }
   function sslo(){
     height=449;
     area(15,26,970,169,'아웃바운드  ·  TLS 연결');
     area(169,262,662,167,second?'서비스 체인  ·  검사 생략':'서비스 체인  ·  복호화 구간',second?muted:rear);
     traffic(['pc','사내 사용자'],['@SSLO','SSL Orchestrator'],['srv','외부 웹 서버'],
       '1 TLS 요청',second?'2 암호문 통과':'6 재암호화 후 전송',second?'3 TLS 응답':'7 TLS 응답',second?'4 암호문 통과':'8 검사 후 TLS 응답');
     put('ips',276,337,['fw','인라인 IPS','1차 검사',second?'off':'']);
     put('dlp',724,337,['srv','인라인 DLP','2차 검사',second?'off':'']);
     if(second){note(500,339,'복호화 예외',control,220);note(500,365,'체인 미지정',gray,200);return}
     wire('mid','ips','2 평문 전달',rear,[[435,132],[238,300]],[328,203,176,-39]);
     wire('ips','mid','3 검사 후 복귀',rear,[[305,305],[457,174]],[393,251,152,-41]);
     wire('mid','dlp','4 평문 전달',rear,[[543,174],[695,305]],[607,251,152,41]);
     wire('dlp','mid','5 검사 후 복귀',rear,[[762,300],[565,132]],[672,203,176,39]);
     note(500,347,'IPS → SSLO → DLP',rear,216);
     note(500,371,'응답도 체인 검사',gray,205);
   }
   function edges(publicPath,privatePath,waap){
     height=442;
     area(248,28,295,395,'F5 글로벌 네트워크',blue);
     area(574,28,411,395,'고객 환경',rear);
     put('user',86,183,['pc','외부 사용자','공개 VIP'],blue);
     put('re',393,183,['~RE','XC 지역 엣지',waap?'XC WAAP':'HTTP 로드밸런서'],blue);
     put('pub',836,91,['srv','공개 원본','공인 주소',publicPath?'':'off']);
     put('ce',678,316,['@CE','고객 엣지','Customer Edge',privatePath?'':'off']);
     put('priv',900,316,['srv','사설 앱','내부 주소',privatePath?'':'off']);
     pair('user','re','1 HTTPS · Anycast','4 HTTPS 응답');
     if(publicPath){
       wire('re','pub','2a 공개 원본 연결',rear,[[457,154],[796,75]],[623,96,235,-13]);
       wire('pub','re','원본 응답',rear,[[796,107],[457,183]],[694,147,168,-13]);
     }
     if(privatePath){
       wire('re','ce','2b 터널 경유',rear,[[458,199],[618,295]],[563,241,157,31]);
       line('ce','priv','3 내부 전달',rear);
       wire('ce','re','T CE가 터널 수립',control,[[618,338],[461,224]],[541,306,170,36],true);
       note(394,348,'IPsec 또는 SSL 터널',control,256);
       if(waap)note(394,292,'WAF · API · Bot · DDoS',rear,251);
     }else note(394,350,'공개 원본에 직접 연결',blue,254);
   }
   function tls(){
     const fail=cfg.client==='failed';
     const groupName=v=>v==='hybrid'?'X25519MLKEM768':'X25519';
     equipmentPair(fail?'앞단 TLS 협상 실패  ·  서버 연결 생략':'TLS 1.3  ·  두 구간의 키 교환 그룹을 독립적으로 협상',
       ['@LTM','BIG-IP LTM','TLS 풀 프록시'],'클라이언트  ·  Client SSL','서버  ·  Server SSL');
     put('user',104,148,['pc','브라우저','고객 단말'],blue);
     put('app',895,148,['srv','업무 서버',fail?'요청 미전달':'원본 API',fail?'off':'']);
     pair('user','mid','1 ClientHello',fail?'2 협상 실패':'2 '+groupName(cfg.client),fail?red:blue);
     if(!fail)pair('mid','app','3 ClientHello','4 '+groupName(cfg.server),rear);
     else note(718,151,'공통 그룹 없음',red,175);
   }

   // Policy enforcement: only permitted requests have an origin-side leg.
   const policies={
     awaf:['@AWAF','BIG-IP Advanced WAF','입력 길이 초과','주문 서비스','투명 모드','차단 모드','보안 로그','위반 항목'],
     afm:['@AFM','BIG-IP AFM','관리 포트 연결','관리 서비스','허용 규칙','거부 규칙','방화벽 로그','접속 대역'],
     swg:['@SWG','SSLO + SWG','외부 웹 접속','외부 사이트','허용 범주','제한 범주','URL 분류','접근 정책'],
     'xc-api-security':['~API','XC HTTP LB','명세 불일치','주문 서버','Report','Block','API 이벤트','OpenAPI 검증'],
     'xc-waf':['~WAF','XC HTTP LB','규칙 위반 요청','웹 서버','Monitoring','Blocking','보안 이벤트','위반 규칙'],
     'xc-bot-defense':['~BOT','XC Bot Defense','로그인 요청','회원 서비스','Flag','Block','봇 분석','자동화 판정'],
     'nginx-waf':['@NGINX','F5 WAF for NGINX','위반 요청','API 서버','탐지 모드','차단 모드','보안 로그','정책 위반'],
     'nginx-dos':['@NGINX','F5 DoS for NGINX','요청량 급증','업무 서버','정상 패턴','완화 적용','동작 분석','서버 상태'],
     'workforce-ai':['~AI','Workforce AI','직원 질문','외부 AI','이용 허용','접근 제한','그룹 정책','민감 정보']
   };
   function policy(){
     const [k,name,q,target,ok,ko,log,field]=policies[id],limit=id==='nginx-dos',deny=second&&!limit;
     const status=third?'민감 정보 가림':second?ko:ok;
     const inbound=id==='afm'?N[0][1]:id==='workforce-ai'?'직원 단말':id==='awaf'?'모바일 앱':'클라이언트';
     const logName=limit?'정상 범위 대조':id==='swg'?'범주별 접근 결정':id==='workforce-ai'?'조직 정책 대조':'이벤트 기록';
     planes('서비스 구간  ·  '+name,(limit?'완화 판단':id==='swg'||id==='workforce-ai'?'정책 관리':'보안 운영')+'  ·  '+log);
     traffic([id==='awaf'?'mobile':'pc',inbound,id==='xc-bot-defense'?'행동 신호 수집':q],
       [k,name,status,deny?'bad':''],['srv',target,deny?'요청 미전달':third?'가린 질문 수신':'요청 처리',deny?'off':''],
       '1 '+q,third?'2 수정한 질문':limit&&second?'2 정상 요청만 전달':'2 요청 전달','3 응답',
       deny?(id==='afm'?'2 연결 거부 예시':'2 차단 응답'):'4 응답 전달',{cut:deny});
     put('hub',500,335,[limit?'screen':'file',log,field],control);
     put('op',110,335,['admin','운영 담당자','정책 설정'],blue);
     put('review',887,335,['screen',limit?'완화 현황':'검토 항목',limit?(second?'회복 여부':'요청량과 지연'):status],control);
     const manage=['swg','workforce-ai'].includes(id);
     if(manage){
       line('op','hub','A 정책 등록',control,0,true);bridge('B 정책 적용');
       line('hub','review','C 적용 범위 확인',control,0,true);
     }else{
       wire('op','mid','A '+(limit?'완화 설정':'정책 적용'),control,[[165,312],[427,126]],[280,212,175,-33.6],true);
       bridge('B '+(limit?'트래픽 관측':'로그 전송 예시'),true);
       line('hub','review','C '+(limit?'부하 추이':'판정 결과 조회'),control,0,true);
     }
   }
   function guard(){
     const reject=second||third,mask=i===3;
     planes('상담 서비스  ·  모델 호출','검사 API  ·  AI Guardrails');
     put('client',110,102,['pc','상담 이용자','질문 입력'],blue);
     put('mid',500,102,['app','상담 앱','검사 결과에 따라 처리']);
     put('origin',887,102,['brain','언어 모델',second?'호출 없음':'답변 생성',second?'off':'']);
     pair('client','mid','1 사용자 질문',second?'4 입력 거부':third?'8 출력 거부':mask?'8 수정 답변':'8 답변 전달');
     if(!second)pair('mid','origin','4 모델 호출','5 생성 답변',rear);
     put('in',225,333,['~IN','입력 검사',second?'차단':'통과',second?'bad':''],rear);
     put('out',775,333,['~OUT','출력 검사',second?'검사 생략':third?'차단':mask?'민감 정보 가림':'통과',second?'off':third?'bad':''],rear);
     wire('mid','in','2 질문 검사',control,[[434,126],[199,298]],[304,196,170,-36]);
     wire('in','mid',second?'3 차단':'3 허용',second?red:control,[[260,298],[415,168]],[362,245,141,-39]);
     if(!second){
       wire('mid','out','6 답변 검사',control,[[585,168],[740,298]],[638,245,140,39]);
       wire('out','mid',third?'7 차단':mask?'7 마스킹':'7 허용',third?red:control,[[801,298],[566,126]],[696,196,168,36]);
     }
     note(500,338,reject?'정책에 따라 중단':mask?'수정 결과 반환':'양방향 검사',reject?red:rear,208);
   }
   function cache(){
     const cdn=id==='xc-cdn',hit=cdn?!i:second;
     equipmentPair(hit?'캐시에서 바로 반환  ·  원본 요청 없음':third?'수정 시각이 같으면 기존 객체를 다시 사용':'캐시 정책을 충족하면 응답을 저장',
       [cdn?'~CDN':'@NGINX',cdn?'XC CDN':'NGINX OSS',hit?'Cache HIT':third?'Soft Purge':'Cache MISS'],
       cdn?'엣지  ·  이미지 캐시':'브라우저  ·  프록시 캐시','원본 서버');
     put('client',108,148,['pc','웹 브라우저','정적 콘텐츠'],blue);
     put('origin',886,148,['srv','원본 서버',hit?'조회 생략':third?'수정 시각 확인':'파일 제공',hit?'off':'']);
     pair('client','mid','1 GET 요청',hit?'2 캐시 응답':'4 콘텐츠 응답');
     if(!hit)pair('mid','origin',third?'2 HEAD 재검증':'2 GET 원본 요청',third?'3 헤더 반환':'3 파일 응답',rear);
     else note(704,151,'원본 조회 생략',muted,207);
   }
   // One-to-many routes and identity-based access; omitted links carry no requests.
   const forks={
     'nginx-gcp':['@NGINX','F5 App Delivery','요청 분배','기존 버전','신규 버전','기존 환경','신규 환경'],
     'nginx-plus':['@NGINX','NGINX Enterprise','업스트림 선택','업무 서버 A','업무 서버 B','서버 A','서버 B'],
     'xc-lb':['~LB','XC HTTP LB','URL 접두어','상품 서버 풀','주문 서버 풀','/products','/orders'],
     'xc-app-stack':['~vK8s','App Stack','가상 사이트 선택','시험 지점','운영 지점','시험 그룹','운영 그룹'],
     pem:['@PEM','BIG-IP PEM','가입자 정책','인터넷','부가 서비스','기본 정책','별도 처리'],
     apm:['@APM','BIG-IP APM','접근 정책','협력사 포털','사내 업무망','웹 포털','SSL VPN · ACL'],
     cgnat:['@CGNAT','BIG-IP CGNAT','주소 변환','IPv4 서버 A','IPv4 서버 B','NAT44','NAT64'],
     'xc-network-connect':['~XC','Network Connect','세그먼트 분리','공통 서비스망','운영 DB망','사내 DNS','운영 전용'],
     'ai-gateway':['~AI GW','AI Gateway','인가와 라우팅','언어 모델','MCP 서버','문서 요약','재고 조회'],
     adsp:['~HTTP LB','F5 XC','원본 그룹 선택','BIG-IP VIP','NGINX','웹 페이지','/api'],
     'xc-waap':['~WAAP','XC HTTP LB','보안 정책','회원 서비스','주문 API','WAF + Bot','API 명세 검사']
   };
   function fork(){
     const [k,title,why,t1,t2,q1,q2]=forks[id],fan=d.layout==='fan',stack=id==='xc-app-stack',nat=id==='cgnat';
     const load=id==='nginx-gcp',plus=id==='nginx-plus',net=id==='xc-network-connect';
     const spread=cfg.route==='both',alt=cfg.route==='b',mix=cfg.route==='top';
     const user=stack?['terminal','배포 도구','CI/CD']:id==='pem'?['mobile','가입자 단말','가입자망']:['pc',N[0][1],N[0][2]];
     const front=load?'Google Cloud':stack?'배포 제어':nat?'가입자망':fan?'요청 출발지':'서비스 접속';
     height=408;area(15,28,274,357,front);area(622,28,362,357,stack?'가상 사이트':net?'연결 대상':nat?'공인 IPv4 구간':'목적지',rear);
     const c=stack?control:blue;
     put('mid',458,178,[k,title,nat?(alt?'NAT64':'NAT44'):why]);
     if(fan){
       const ks=net?['net','net']:id==='ai-gateway'?['app','agent']:nat?['mobile','mobile']:['pc',id==='xc-waap'?'mobile':'pc'];
       for(let j=0;j<2;j++){
         const on=j?alt||mix||spread:!alt;
         put('u'+j,118,95+163*j,item(j,ks[j],on?'':'off'),blue);
         if(on)line('u'+j,'mid',(j?'1b ':'1a ')+(nat?(j?'IPv6':'IPv4'):id==='apm'?(j?'계정 · 단말 확인':'협력사 인증'):net?'분리 경로':N[j][2]),blue);
       }
     }else{
       put('user',117,178,user,blue);
       pair('user','mid',stack?'1 배포 명세':id==='pem'?'1 가입자 세션':'1 HTTPS 요청',stack?'3 배포 상태':id==='pem'?'':'4 응답',c,stack);
     }
     for(let j=0;j<2;j++){
       const active=j?b:a,fail=cfg.stop===j+3;
       const text=load?(j?['0%','5%','100%']:['100%','95%','0%'])[i]:plus?(fail?'점검 실패':!active?'정비 중':'정상'):
         stack?N[3+j][2]:nat?'공인 IPv4':id==='adsp'?(j?'쿠버네티스':'데이터센터'):N[3+j][2];
       const kind=id==='adsp'?(j?'@NGINX':'@LTM'):stack?'#Pod':net?(j?'db':'dns'):id==='ai-gateway'&&!j?'brain':id==='pem'&&!j?'net':'srv';
       put('d'+j,859,95+163*j,[kind,j?t2:t1,text,fail?'bad':active?'':'off']);
       const ask=(j?'2b ':'2a ')+(load?text+' 분배':plus?'새 요청':j?q2:q1);
       if(active){
         if(stack||id==='pem')line('mid','d'+j,ask,rear,0,stack);
         else pair('mid','d'+j,ask,j?'3b 응답':'3a 응답',rear);
       }else if(fail)line('mid','d'+j,'H 상태 점검 실패',red,0,true);
     }
     if(nat&&alt)note(450,345,'DNS64 합성 주소 사용',control,285);
     if(net)note(450,345,'개발망 ↔ 운영망 분리',control,280);
     if(plus||load)note(450,345,'요청마다 한 서버 선택',gray,277);
   }
   function defense(){
     const hybrid=id==='dhd';
     height=385;
     area(235,27,424,333,'상위망  ·  경로 전환',blue);area(683,27,300,333,'고객 네트워크',rear);
     put('in',96,175,['net','인터넷','보호 대역'],blue);
     put('isp',432,88,['network','기존 인터넷 회선',second?'우회 중':'기본 경로',second?'off':''],blue);
     put('scrub',432,263,['~DDoS','클라우드 정제',second?'정상 트래픽 선별':'전환 대기',second?'':'off']);
     put('dst',824,175,hybrid?['@DHD','현장 DHD','업무 서버 앞단']:['network','고객망','서비스 대역']);
     const via=second?'scrub':'isp';
     line('in',via,second?'1 보호 경로 전환':'1 평시 유입');
     line(via,'dst',second?(hybrid?'2 정제 트래픽':'2 GRE 복귀 예시'):'2 일반 전달',rear);
   }

   // Operation-specific labels. The dashed links are control or telemetry paths.
   const managers={
     cnf:['net','#CNF','srv','file','#CTL','fw','가입자 패킷','허용 패킷','정책 변경','방화벽 설정','정책 적용'],
     bigiq:['pc','@LTM','srv','admin','@BIG-IQ','screen','VIP 접속','풀 멤버 선택','템플릿 선택','배포 결과','서비스 배포'],
     cis:['pc','@LTM',second?'network':'#Pod','file','#CIS','file','VIP 접속',second?'노드 IP로 전달':'파드 IP로 전달','엔드포인트 변경','작업 기록','풀 멤버 갱신'],
     'nginx-ingress':['pc','@NGINX','#Pod','file','#NIC','file',second?'/pay':'/orders','경로 일치','Ingress 갱신','상태 보고','설정 갱신'],
     'nginx-gateway':['pc','@NGINX','#Pod','file','#NGF','file','검색 요청',third?'가중치 선택':'기존 경로','경로 변경','검증 결과',second?'반영 전 검토':'설정 반영'],
     'nginx-azure':['pc','~NGINX','srv','file','screen','admin','HTTPS','백엔드 전달','임계값 설정',third?'알림 발송':'지표 조회','지표 게시',true],
     'xc-client-side-defense':['app','pc','srv','file','~CSD','admin','스크립트 로드','외부 통신','기준 대조','통신 내역 검토','관찰 결과',true],
     'xc-customer-edge':['pc','@CE','srv','admin','~XC','@CE','내부 VIP','포털 요청','정책 선택','지점 배포','현장 정책 배포'],
     'xc-app-connect':['app','~LB','srv','db','~XC','file','재고 API','서버 선택','서버 목록','풀 구성','원본 목록 반영']
   };
   function manager(){
     const [l,m,r,op,ctrl,view,t1,t2,t3,t4,t5,down]=managers[id],deny=cfg.stop===1;
     planes(d.lanes[0]+'  ·  데이터 경로',d.lanes[1]+(down?'  ·  관측 경로':'  ·  제어 경로'));
     const state=on=>on?'':'off';
     put('client',113,103,item(0,l,state(a)),blue);put('mid',500,103,item(1,m,deny?'bad':''));
     put('origin',887,103,item(2,r,state(a&&!deny)),rear);
     put('op',113,335,item(3,op,state(b)),control);
     put('hub',500,335,item(4,ctrl,state(b)),control);
     put('view',887,335,item(5,view,state(b)),control);
     if(a){
       if(down&&id==='xc-client-side-defense'){
         line('client','mid','1 '+t1);line('mid','origin','2 '+t2,rear);
       }else if(deny){
         line('client','mid','1 '+t1,red);note(717,108,'정책 차단',red,200);
       }else{
         pair('client','mid','1 '+t1,'4 응답');
         pair('mid','origin','2 '+t2,'3 응답',rear);
       }
     }else note(298,108,'서비스 경로',gray,170);
     if(b){
       line('op','hub','A '+t3,control,0,true);
       if(id==='nginx-azure'&&!third)line('view','hub','C '+t4,control,0,true);
       else line('hub','view',(id==='nginx-gateway'&&second?'B ':'C ')+t4,control,0,true);
       if(id==='nginx-gateway'&&second)note(500,227,'참조 검증 후 반영',control);
       else bridge('B '+t5,down);
     }else note(302,339,'관리 경로',gray,180);
   }
   const twins={
     'xc-dns':[['pc','dns','~DNS','이름 질의','A 레코드 조회','IP 응답','IP 반환'],['pc','@VIP','srv','HTTPS 접속','웹 요청','웹 응답','페이지 반환']],
     'xc-dns-lb':[['pc','dns','~DNS LB','이름 질의','주소 선택 요청',third?'복구 센터 IP':'주 센터 IP','VIP 반환'],['pc','@VIP','srv','새 HTTPS 연결','웹 요청','웹 응답','HTTPS 응답']],
     'xc-synthetic-monitoring':[['~HTTP','srv','screen','HTTPS 검사','본문 비교'],['~DNS','dns','screen','A 레코드 질의','IP 비교']],
     'xc-overview':[['pc','~RE','srv','공개 VIP','원본 요청','원본 응답','HTTPS 응답'],['pc','@CE','srv','내부 VIP','사내 연결','내부 응답','결과 전달']],
     'ai-security':[['~TEST','~RULE','~AI','위반 사례','승인 규칙','','',true],['pc','~AI','brain','질문','연락처 가림','답변','결과 전달']],
     'nginx-one':[['file','@NGINX','srv','구성 선택','VM 배포','','',true],['file',second?'#NIC':'#NGF','#K8s','구성 선택','클러스터 배포','','',true]],
     rseries:[['pc','@LTM','srv','대외망 VLAN','주문 처리','주문 응답','고객 응답'],['pc','@LTM','srv','사내망 VLAN','업무 처리','업무 응답','직원 응답']],
     ve:[['pc','@VE','srv','외부 vNIC',third?'포트 그룹 오류':'내부 vNIC',third?'':'서버 응답',third?'':'VIP 응답'],['admin','network','screen','관리망 접속','관리 화면 조회','설정 정보','조회 결과',true]],
     k8s:[['net','#TMM','#Pod','인바운드 VIP','파드 선택','파드 응답','외부 응답'],['#Pod','#TMM','srv','아웃바운드','SNAT 적용','API 응답','파드로 전달']],
     cne:[['pc',second?'#CNF':'#BNK',second?'net':'#Pod',second?'가입자 IP':'웹 요청',second?'주소 변환':'파드 선택','응답','결과 전달'],['terminal','#eBPF','screen','통신 정보','지표 집계','','',true]],
     ebpf:[['app','#Pod','#Pod','주문 호출','재고 확인','수량 응답','주문 결과'],['terminal','#eBPF','screen','커널 이벤트','연결 분석','','',true]],
     automation:[['terminal','@DO','@AS3','초기 구성','완료 후 별도 호출','','',true],['@BIG-IP','@TS','screen','통계 · 이벤트','외부 전송','','',true]]
   };
   function parallel(){
     planes(...d.lanes);
     twins[id].forEach(([l,m,r,q,f,ret,back,mgmt],j)=>{
       const on=j?b:a,y=j?335:103,abc=j?'B':'A',c=mgmt?control:j?rear:blue;
       const keys=['left'+j,'mid'+j,'right'+j],start=j*3;
       [l,m,r].forEach((k,n)=>{
         const idx=start+n,status=cfg.stop===idx?'bad':!on||cfg.stop===idx-1?'off':'';
         put(keys[n],[113,500,887][n],y,item(idx,k,status),c);
       });
       const [u,v,z]=keys;
       if(!on){note(300,y+6,'별도 경로',gray,180);return}
       const prefix=j&&a&&['xc-dns','xc-dns-lb'].includes(id)?4:0;
       const no=n=>mgmt||(!prefix&&a&&b&&j)?abc+n+' ':n+prefix+' ';
       pair(u,v,no(1)+q,back?no(4)+back:'',c,mgmt);
       if(id==='automation'&&!j&&cfg.stop!==1){
         wire(u,z,'A2 AS3 별도 호출',control,[[155,127],[240,127],[240,185],[764,185],[764,128],[824,128]],[685,167,155],true);
       }else if(cfg.stop===start+1)note(708,y+6,'후속 배포 보류',red,190);
       else pair(v,z,no(2)+f,ret?no(3)+ret:'',cfg.stop===start+2?red:c,mgmt);
     });
     if(id==='rseries')note(500,227,'하나의 rSeries  ·  테넌트별 독립 구성',tone);
     if(id==='xc-dns'||id==='xc-dns-lb')note(500,227,'HTTPS 연결은 DNS를 거치지 않고 선택한 VIP로 직접 접속',ink);
     if(id==='ve')note(500,227,'가상화 호스트  ·  관리 NIC와 서비스 NIC 분리',tone);
     if(id==='automation')note(500,227,'DO와 AS3는 배포 시스템이 각각 호출',control);
     if(id==='k8s')note(500,227,'서로 다른 두 연결  ·  각각의 응답은 원래 경로로 복귀',tone);
   }
   function observe(){
     const big=id==='insight',kind=big?'@BIG-IP':'@NGINX';
     height=411;
     area(15,28,297,362,big?'수집 대상 센터':'관리 인스턴스');
     area(680,28,304,362,'운영과 분석',rear);
     put('hub',496,181,item(2,big?'~Insight':'~Console'));
     for(let j=0;j<2;j++){
       const y=j?272:92,on=j?b:a;
       put('dev'+j,147,y,item(j,kind),blue);
       put('user'+j,850,y,item(j+3,j?'admin':'screen',on?'':'off'));
       line('dev'+j,'hub',j?'B 운영 정보':'A 운영 정보',blue,0,true);
       if(on)line('hub','user'+j,(j?'D ':'C ')+N[j+3][2],rear,0,true);
     }
     note(495,336,'사용자 트래픽은 장비에서 처리',gray,330);
   }
   function portfolio(){
     const waap=id==='xc-waap',xc=id==='xc-overview';
     if(cfg.art==='compare'){
       const {before,after}=d.portfolio;
       planes('도입 전  ·  개별 운영','도입 후  ·  공통 기준 적용');
       [before,after].forEach(({nodes:list,note:desc},j)=>{
         const y=j?322:91,c=j?rear:blue;
         const from='team'+j;
         put(from,500,y,['admin',j?'공통 운영 기준':'운영 담당자'],c);
         [0,1,2].forEach((idx)=>{
           const x=[108,500,893][idx],name=list[idx][1];
           if(idx===1){nodes[from].sub=name;return}
           const key='side'+j+idx;
           put(key,x,y,[list[idx][0],name],c);
           line(from,key,idx===0?(j?'A 공통 관리':'A 별도 확인'):(j?'B 공통 관리':'B 별도 확인'),c,0,true);
         });
         note(500,y+92,desc,c,820);
       });
     }else{
       height=432;
       area(14,28,972,385,d.portfolio.center+'  ·  적용 영역',rear);
       put('app',500,182,[xc?'~XC':waap?'~WAAP':'app',xc?'F5 Distributed Cloud':waap?'XC WAAP':'업무 앱',xc?'연결과 보호':waap?'HTTP LB 보안':'F5 ADSP']);
       d.portfolio.areas.forEach(([k,title,desc,extra],j)=>{
         const left=j%2===0,key='area'+j;
         put(key,left?125:875,j<2?97:282,[k,title.replace(/^0\d +/,''),extra],left?blue:rear);
         line('app',key,String.fromCharCode(65+j)+' '+desc,left?blue:rear,0,true);
       });
       note(500,365,'업무에 필요한 기능을 선택해 적용',gray,420);
     }
   }

   const builds={
     velos:[['rack','wafer','layers','#VM','screen'],'VELOS  ·  물리 자원','파티션과 테넌트','슬롯 확인','장착','자원 배정','배포 후 확인'],
     'xc-mobile-app-shield':[['code','~Shield','file','mobile','app'],'빌드와 배포','사용자 단말','빌드 산출물','보호된 앱','설치','검사 통과'],
     'nginx-local':[['admin','@NIM','inspect','agent','@NGINX'],'내부 운영망','관리 대상 서버','변경 등록','구문 검증','승인 후 게시','설정 적용'],
     'ai-remediate':[['file','~Rule','inspect','admin','~AI'],'평가 결과와 규칙 검증','승인과 정책 적용','위반 결과','규칙 후보','시험 결과','승인 후 적용'],
     as3:[['file','code','inspect','@AS3','screen'],'배포 전 검사','BIG-IP 배포와 확인','선언 입력','사전 검증','deploy','VIP 테스트']
   };
   function build(){
     const [icons,top,low,...labels]=builds[id],end=cfg.stop??4;
     planes(top,low);
     icons.forEach((k,j)=>{
       const x=[112,500,886,684,224][j],y=j<3?102:334;
       put('n'+j,x,y,item(j,k,end<j?'off':cfg.stop===j?'bad':''),cfg.focus===j?tone:blue);
     });
     for(let j=1;j<=end;j++){
       const key=j+' '+labels[j-1],c=j===cfg.stop?red:j<=2?blue:rear;
       if(j===3)wire('n2','n3',key,c,[[886,182],[886,334],[747,334]],[819,315,130]);
       else line('n'+(j-1),'n'+j,key,c);
     }
     if(cfg.stop!==undefined)note(500,226,mode[0]+'  ·  '+N[cfg.stop][2],red,605);
     else note(500,226,'현재 단계  ·  '+N[cfg.focus][1],tone,605);
   }
   const cycles={
     'ai-red-team':[['file','brain','screen','admin'],'시험 환경  ·  AI Red Team','평가 요청','대화 기록','위반 사례','재평가'],
     'xc-web-app-scanning':[['app','~WAS','file','admin'],'웹 앱과 API  ·  승인된 점검 범위','대상 승인','점검 결과','수정 요청','재확인'],
     'xc-managed':[['screen','admin','pc','file'],'관리형 서비스  ·  고객과 F5 운영팀','이벤트 검토','변경 승인','조치 내역','재점검']
   };
   function cycle(){
     const [icons,title,...names]=cycles[id];
     height=426;
     area(15,27,970,377,title,tone);
     icons.forEach((k,j)=>put('n'+j,[212,787,787,212][j],j<2?86:305,item(j,k),cfg.focus===j?tone:blue));
     const c=j=>j===cfg.focus?rear:blue;
     line('n0','n1','1 '+names[0],c(1));
     wire('n1','n2','2 '+names[1],c(2),[[787,166],[787,265]],[866,214,133]);
     line('n2','n3','3 '+names[2],c(3));
     wire('n3','n0','4 '+names[3],c(0),[[212,265],[212,166]],[132,214,136],true);
     note(500,209,mode[0],tone,290);note(500,235,N[cfg.focus][2],gray,290);
   }
   if(id==='ltm')ltm();
   else if(id==='sslo')sslo();
   else if(id==='dns')dns();
   else if(id==='local-api')localApi();
   else if(id==='ai-guardrails')guard();
   else if(id==='pqc')tls();
   else if(id==='xc-network'||(id==='xc-waap'&&cfg.art==='areas'))edges(a,b,id==='xc-waap');
   else if(cfg.art)portfolio();
   else if(id==='xc-cdn'||id==='nginx-oss')cache();
   else if(id==='xc-ddos'||id==='dhd')defense();
   else if(id==='insight'||id==='nginx-console')observe();
   else if(policies[id])policy();
   else if(forks[id])fork();
   else if(managers[id])manager();
   else if(twins[id])parallel();
   else if(builds[id])build();
   else if(cycles[id])cycle();
   else throw Error('No architecture for '+id);

   // Keep stopped paths explicit even when validation fails at the very first step.
   const desc=mode[0]+'. '+mode[1]+' '+links.map(e=>nodes[e.a].name+' → '+nodes[e.b].name+' ('+e.t+')').join('. ');
   const svg=(kind,w,h,s)=>'<svg class="map-'+kind+'" viewBox="0 0 '+w+' '+h+'" role="img" aria-label="'+esc(desc)+'" xmlns="http://www.w3.org/2000/svg">'+s+'</svg>';
   const wide=svg('wide',1000,height,zones+wires+stamps+Object.values(nodes).map(n=>device(n)).join('')+extras);
   // Collapse opposite directions into a single row, preserving both step numbers.
   const rows=[];
   for(const e of links){
     const pair=rows.find(row=>!row.rev&&row.a===e.b&&row.b===e.a);
     if(pair)pair.rev=e;else rows.push({...e});
   }
   rows.sort((a,b)=>(parseInt(a.t)||99)-(parseInt(b.t)||99));
   const mobile=rows.map(({a,b,c,t,dash,rev},j)=>{
     const y=40+j*111;
     const left=nodes[a],right=nodes[b];
     const leg=(from,to,dy,title,color,dotted)=>arrow([[from,y+dy],[to,y+dy]],color,dotted)+tag(180,y+dy+(dy>0?17:-17),title.replace('iControl REST  ·  TCP 443','REST · TCP 443').replace('메타데이터  ·  TCP 6514','TLS · TCP 6514').replace('TCP / TLS → VIP:443','TLS → VIP:443'),color,152,0,13);
     return (j?block(8,y-43,344,1,'#dfe6ef'): '')+
       device({...left,x:53,y},true)+device({...right,x:307,y},true)+
       leg(99,261,rev?-9:1,t,c,dash)+(rev?leg(261,99,16,rev.t,rev.c,rev.dash):'');
   }).join('');
   // Do not omit a failed member or an unreachable origin on a narrow screen.
   const idle=Object.values(nodes).filter(n=>!links.some(e=>e.a===n.id||e.b===n.id)&&
     (n.state==='bad'||/미전달|미도달|호출 없음|정비 중|검사 생략/.test(n.sub)));
   const base=rows.length*111;
   const states=idle.map((n,j)=>{
     const y=base+32+j*43,c=n.state==='bad'?red:gray;
     return block(8,y-30,344,1,'#dfe6ef')+glyph(28,y-9,n.state==='bad'?'deny':'server',22,c)+
       fit(51,y-4,n.name+(n.sub?'  ·  '+n.sub:''),14,c,650,295,'start');
   }).join('');
   const narrow=svg('small',360,base+idle.length*43,mobile+states);
   return compact?narrow:wide+narrow;
 }
 return draw;
}

// Shared vector drawing primitives. The two layouts use the same state and descriptions.
const Brochure = (()=>{
 const black='#142032',line='#cfd8e3',white='#fff';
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
 const visual=createArchitecture({rect,label,glyph});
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
 // Deep links point to the specific mechanism in the example.
 const docs={
   ltm:['풀 프록시 동작','https://my.f5.com/manage/s/article/K70671013'],
   'xc-waap':['RE와 CE 연동','https://docs.f5.com/distributed-cloud/how-to/app-networking/ha-apps-vs/'],
   'xc-network':['CE 터널 설정','https://docs.f5.com/distributed-cloud/ves-concepts/f5-xc-customer-edge/'],
   'xc-bot-defense':['Bot Defense 설정','https://docs.f5.com/distributed-cloud/how-to/configuring-bot-defense/configure-bot-defense/bot-defense-waap/'],
   'xc-lb':['HTTP LB 경로 설정','https://docs.f5.com/distributed-cloud/how-to/app-networking/http-load-balancer/'],
   'ai-guardrails':['검사 API','https://docs.aisecurity.f5.com/operations/post_scans.html']
 };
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
    <div class="b-references">${docs[p.id]?`<a href="${esc(docs[p.id][1])}" target="_blank" rel="noopener">${esc(docs[p.id][0])} ${icon('outside')}</a>`:''}<a href="${esc(p.guide)}" target="_blank" rel="noopener">${esc(({dns:'GSLB 센터 선택','xc-mobile-app-shield':'Mobile App Shield 개요'})[p.id]||data.manual)} ${icon('outside')}</a>${data.url?`<a href="${esc(data.url)}" target="_blank" rel="noopener">${esc(data.extra)} ${icon('outside')}</a>`:''}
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
   graphics.style.maxWidth=scale===100?'max(700px, calc((100dvh - 265px) * 2.1))':'none';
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
 return {body,openMap,zoom,setMode,visual};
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
function diagram(p){
 return `<figure class="architecture">
   <a class="compare-map" href="#product/${p.id}" aria-label="${esc(p.name)} 개념도 상세 보기">${Brochure.visual(p,0,true)}</a>
   <figcaption>${esc(p.brochure.modes[0][1])}</figcaption>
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
