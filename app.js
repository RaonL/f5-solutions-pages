'use strict';
// Text is keyed by the logical edge (raw), not the SVG drawing order.
// Display numbers, labels, endpoints and colors always come from the selected topology.
function describeFlow(p,i,nodes,links){
 const {id,brochure:d}=p, [title,,cfg]=d.modes[i];
 if(id==='ai-gateway')return {
   '1a':'업무 앱에서 문서 요약을 요청하면 게이트웨이가 팀의 모델 이용 권한을 확인합니다.',
   '2a':'AI Guardrails 정책으로 입력을 검사하고 Model Gateway가 허용된 모델 중 하나를 선택합니다.',
   '3a':'선택한 모델이 요약문을 반환하면 게이트웨이가 해당 모델의 토큰 사용량을 집계합니다.',
   '4a':'응답에 민감정보가 있는지 정책에 따라 검사한 뒤 업무 앱에 요약문을 전달합니다.',
   '1b':'상담 에이전트가 상품 번호로 재고 조회를 요청합니다.',
   '2b':'MCP Gateway가 에이전트의 도구별 권한을 확인하고 재고 조회만 허용합니다.',
   '3b':'MCP 서버가 조회한 재고 수량을 게이트웨이로 돌려줍니다.',
   '4b':'게이트웨이가 상담 에이전트에 수량을 전달하고 어떤 도구를 호출했는지 기록합니다.'
 };
 if(p.slug){
   if(links.length!==Object.keys(cfg).length)throw Error('Unexpected case step count '+p.slug+' '+title);
   return cfg;
 }
 const alt=i===1,last=i===2, src=k=>nodes[k]?.name, detail=k=>nodes[k]?.sub;
 const deny=alt&&id!=='nginx-dos', privateEdge=id==='xc-network'||id==='xc-waap'&&cfg.art==='areas';
 const describe=(...values)=>Object.fromEntries(values.map((v,j)=>[j+1,v]));
 const role=(A,B,C,D)=>({A,B,C,D});
 const content={
   pqc:describe('브라우저가 지원하는 TLS 키 교환 그룹을 제안합니다.',
     i===3?'공통 그룹이 없어 앞단 연결이 실패합니다. 원본에는 요청을 보내지 않습니다.':'Client SSL 프로파일과 단말이 허용한 '+(cfg.client==='hybrid'?'하이브리드 그룹':'기존 그룹')+'을 선택합니다.',
     'BIG-IP가 Server SSL 프로파일에 따라 별도 TLS 연결을 요청합니다.',
     '업무 서버와 '+(cfg.server==='hybrid'?'하이브리드':'기존')+' 방식으로 협상합니다. 앞단과 세션 키가 다릅니다.'),
   'xc-cdn':describe('브라우저가 엣지에 이미지 파일을 요청합니다.',
     !i?'유효한 사본이 있어 원본에 접속하지 않고 이미지를 반환합니다.':alt?'Hard Purge로 사본이 삭제되어 원본에서 파일을 다시 요청합니다.':'Soft Purge로 사본이 만료되어 원본의 수정 시각을 확인합니다.',
     alt?'원본이 이미지 본문을 보내면 정책에 따라 캐시에 저장합니다.':'원본이 헤더를 반환합니다. 수정 시각이 같아 기존 사본을 재사용합니다.',
     alt?'새로 받은 이미지를 브라우저에 보냅니다.':'재검증한 이미지를 브라우저에 보냅니다.'),
   'nginx-oss':describe('브라우저가 NGINX에 정적 파일을 요청합니다.',alt?'캐시가 유효해 저장된 파일을 바로 보냅니다.':'캐시에 사본이 없어 원본 서버에 파일을 요청합니다.',
     '파일을 수신하고 캐시 정책을 만족하면 저장합니다.','브라우저에 요청한 파일을 보냅니다.'),
   'xc-ddos':describe(alt?'보호 대상 대역의 트래픽을 F5 정제 경로로 전환합니다.':'인터넷 트래픽이 기존 통신망으로 유입됩니다.',
     alt?'공격 트래픽을 걸러낸 뒤 정상 패킷을 GRE 터널로 고객망에 돌려줍니다.':'고객망이 기존 회선으로 트래픽을 받습니다. 정제 경로는 대기합니다.'),
   'ai-red-team':describe(last?'수정한 권한을 대상으로 같은 조건의 평가를 다시 요청합니다.':'업무 규칙과 범위를 정해 시험용 AI를 평가합니다.',
     '모의 대화와 도구 호출 결과를 수집합니다.',alt?'권한을 벗어난 호출을 찾아 담당자에게 전달합니다.':'업무 규칙을 위반한 사례와 재현 조건을 전달합니다.',
     '정책을 수정한 뒤 같은 기준으로 위반 건수를 비교합니다.'),
   'xc-managed':describe('관제팀이 주문 차단 시각과 탐지 규칙을 고객에게 전달합니다.',
     alt?'고객이 정상 주문을 확인하고 예외 범위를 승인합니다.':'고객이 업무 영향을 확인한 뒤 변경 범위를 승인합니다.',
     '운영팀이 승인받은 정책을 적용하고 변경 내역을 공유합니다.',
     last?'정상 주문 성공 여부와 동일 규칙의 차단 건수를 대조합니다.':'적용 결과를 관제팀과 함께 검토해 다음 점검에 반영합니다.'),
   'xc-web-app-scanning':describe(!i?'자산 대장과 소유자를 대조해 점검이 승인된 범위만 선택합니다.':'승인한 웹 앱과 API의 점검 범위를 확인합니다.',
     '스캐너가 점검 결과를 보고서로 정리합니다.',alt?'담당 팀에 우선순위와 영향 범위를 함께 전달합니다.':'보고서에서 조치가 필요한 항목을 담당 팀에 보냅니다.',
     last?'같은 조건으로 재점검하고 미해결 항목을 남깁니다.':'수정한 자산을 다시 확인할 목록에 넣습니다.'),
   'ai-remediate':describe(last?'사용자 정의 위반 사례가 없어 규칙 생성을 시작하지 않습니다.':'사용자 정의 위반 사례를 규칙 생성에 사용합니다.',
     '후보 규칙이 정상 상담과 위반 사례를 구분하는지 시험합니다.',alt?'정상 요청까지 차단해 담당자가 배포를 보류합니다.':'담당자가 오탐과 미탐을 검토하고 적용할 프로젝트를 승인합니다.',
     '승인한 규칙을 해당 프로젝트의 AI Guardrails에 반영합니다.'),
   'nginx-local':describe('담당자가 로컬 콘솔에 변경안을 등록합니다.',alt?'구문 오류가 있어 게시를 보류합니다. 기존 설정은 유지됩니다.':'구문과 적용할 서버 그룹을 확인합니다.',
     '검토한 설정을 대상 서버의 에이전트에 게시합니다.','각 에이전트가 설정을 적용하고 결과를 확인합니다.'),
   as3:describe(alt?'필수 속성이 누락돼 선언을 제출하기 전에 중단합니다.':'JSON 선언에 필요한 속성과 자료형을 검사합니다.',
     'dry-run으로 서비스 구성을 미리 검증합니다.','검증한 선언을 BIG-IP에 적용합니다.',
     last?'VIP 응답에 실패해 풀 멤버와 서버망 경로를 점검합니다.':'VIP에 접속해 배포한 서비스가 응답하는지 확인합니다.'),
   velos:describe(alt?'빈 슬롯이 없어 증설을 중단합니다.':'섀시에 추가할 블레이드와 가용 슬롯을 확인합니다.',
     '장착한 블레이드의 슬롯을 업무 파티션에 배정합니다.',last?'가용 메모리가 부족해 테넌트 배포를 보류합니다.':'파티션 자원을 테넌트에 할당합니다.',
     '배포 후 VIP 응답과 부하 처리 상태를 확인합니다.'),
 };
 if(privateEdge)return {
   1:'외부 사용자의 HTTPS 요청을 지역 엣지(RE)의 공개 VIP에서 받습니다.',
   '2a':'RE가 직접 접근할 수 있는 공개 원본을 선택합니다.',
   '3a':'공개 원본이 요청 처리 결과를 RE로 반환합니다.',
   '2b':'RE가 미리 연결된 터널을 통해 고객 엣지(CE)로 요청을 전달합니다.',
   '3b':'CE가 내부 주소로 앱에 연결합니다. 응답도 CE와 RE를 거쳐 돌아갑니다.',
   4:'RE가 선택한 원본의 응답을 클라이언트에 반환합니다.',
   T:'CE가 RE로 보안 터널을 수립합니다. 사설 앱을 게시하기 위한 사전 연결입니다.'
 };
 if(cfg.art==='areas')return id==='adsp'?
   role('이름 조회와 접속 위치에 맞춰 서비스 주소를 선택하고 요청을 분산합니다.',
        '웹 요청과 API 호출을 검사하고 자동화된 접근과 서비스 거부 공격에 대응합니다.',
        '데이터센터와 클라우드 등 운영 환경에 맞는 배포 방식을 선택합니다.',
        '서비스 상태와 이벤트를 분석하고 반복적인 설정 작업을 자동화합니다.'):
   role('서비스 앞단에서 웹 공격과 API 위반, 자동화된 요청을 검사합니다.',
        '각 환경의 네트워크를 연결하거나 특정 앱에만 접근할 수 있도록 구성합니다.',
        '컨테이너로 만든 서비스를 선택한 지점과 엣지 사이트에 배포합니다.',
        '콘솔에서 사이트별 정책과 트래픽, 보안 이벤트를 확인합니다.');
 if(cfg.art==='compare'){
   const [A1,A2,B1,B2]={
     'xc-waap':['웹 방화벽에서 차단된 요청을 확인합니다.','API 관리 도구에서 같은 요청의 위반 내역을 찾습니다.','XC 콘솔에서 웹 서비스의 정책과 이벤트를 함께 확인합니다.','주문 API에 적용한 명세와 경로별 예외를 같은 콘솔에서 확인합니다.'],
     adsp:['데이터센터 장비에서 서비스별 분산 정책을 확인합니다.','클라우드의 접근 제어 설정을 별도로 확인합니다.','데이터센터의 BIG-IP에 앱별 전송과 보안 기준을 적용합니다.','클라우드 앱에도 같은 운영 기준에 맞춰 XC 정책을 구성합니다.'],
     'xc-overview':['본사 전산센터의 연결과 보안 설정을 확인합니다.','각 지점에서 사용 중인 연결 정책을 따로 확인합니다.','온프레미스 앱의 연결과 보호 정책을 XC에서 관리합니다.','공통 정책을 적용할 지점을 선택하고 사이트별 적용 결과를 확인합니다.']
   }[id];
   return {A1,A2,B1,B2};
 }
 if(content[id])return content[id];

 // Each rule has its own decision and observation points. The deny path ends at 2.
 const rules={
   afm:[alt?'외부 단말이 관리용 VIP의 서비스 포트에 접속합니다.':'관리망 단말이 허용된 포트로 연결을 시작합니다.','출발지 대역과 포트가 일치해 관리 서버로 연결합니다.','거부 규칙이 연결을 막습니다. 관리 서버에는 도달하지 않습니다.','관리망 주소와 서비스 포트','출발지와 일치 규칙','연결 허용 또는 거부 사유'],
   swg:['사내 단말이 외부 웹사이트에 접속합니다.','업무용으로 승인된 범주여서 외부 사이트에 연결합니다.','제한 범주에 해당해 외부 전송을 중단합니다.','웹사이트 범주와 예외 목록','SSLO의 SWG 정책','사용자별 접근 범위'],
   'xc-waf':['요청이 XC 웹 방화벽의 탐지 규칙에 일치합니다.','Monitoring 모드에서 탐지 내용을 남기고 원본으로 전달합니다.','Blocking 모드의 차단 규칙이 일치해 XC가 응답합니다.','HTTP LB의 웹 방화벽 정책','탐지한 규칙과 요청 정보','실제 조치와 오탐 여부'],
   'xc-bot-defense':['보호 대상 로그인 경로에서 브라우저 신호를 분석합니다.','Flag 설정에 따라 자동화 판정을 표시하고 요청은 전달합니다.','Block 설정으로 자동화 요청을 회원 서비스 앞에서 차단합니다.','보호 경로와 자동화 조치','봇 판정과 실제 조치','Flag와 Block의 차이'],
   'nginx-waf':['NGINX가 API 요청을 웹 방화벽 규칙과 대조합니다.','탐지 모드가 위반을 남기고 API 서버를 호출합니다.','NGINX가 정책에 따라 차단 응답을 직접 반환합니다.','API 경로의 위반 처리 방식','HTTP 위반과 일치 규칙','차단 전환 시 영향 범위'],
   'nginx-dos':[alt?'요청 패턴이 달라지고 백엔드 응답도 느려집니다.':'행사로 요청이 늘었지만 이용 패턴과 서버 상태는 정상입니다.',alt?'완화 대상 요청을 제한하며 정상 요청은 계속 전달합니다.':'정상적인 증가로 판단해 서비스를 계속 제공합니다.','','동작 기반 완화 정책','요청 패턴과 백엔드 상태',alt?'완화 후 서버 회복 여부':'평상시와 행사 중 부하 차이'],
   'workforce-ai':['직원의 소속 그룹과 외부 AI 이용 권한을 대조합니다.',last?'연락처를 가린 질문만 승인된 AI에 보냅니다.':'승인된 서비스에 허용된 질문을 원문 그대로 보냅니다.','승인 목록에 없는 서비스여서 외부로 질문을 보내지 않습니다.','그룹별 이용 범위','질문 보호 정책','허용 서비스와 가림 대상']
 };
 if(id==='afm'||id==='xc-bot-defense'){
   const [one,two,blocked]=rules[id];
   const [A,B,C]={
     afm:['허용할 출발지와 서비스 포트를 규칙에 지정합니다.','가상 서버에서 접근 제어 정책을 적용합니다.','로깅을 켠 규칙에서 출발지와 허용·거부 결과를 확인합니다.'],
     'xc-bot-defense':['로그인 경로를 보호 대상으로 지정합니다.',alt?'자동화로 판정한 요청에 Block을 적용합니다.':'자동화로 판정한 요청에 Flag를 적용합니다.','봇 판정 결과와 실제 요청 처리 내역을 대조합니다.']
   }[id];
   return {1:one,2:deny?blocked:two,3:src('origin')+'에서 처리 결과를 돌려줍니다.',4:'허용된 연결로 응답을 반환합니다.',A,B,C};
 }
 if(rules[id]){
   const [input,allowed,blocked,rule,log,review]=rules[id],manage=['swg','workforce-ai'].includes(id);
   return {1:input,2:deny?blocked:allowed,
     3:src('origin')+'에서 처리한 결과를 '+src('mid')+'에 반환합니다.',
     4:src('mid')+'에서 '+src('client')+' 쪽으로 응답을 돌려줍니다.',
     A:rule+' 설정을 반영합니다.',
     B:manage?log+' 적용 조건을 연결합니다.':log+' 등을 수집해 분석합니다.',
     C:review+' 등을 확인합니다.',D:'서버의 응답 상태와 트래픽 변화를 함께 살펴봅니다.'};
 }
 const branch={
   'nginx-gcp':['Google Cloud의 서비스 주소로 접속합니다.','기존 버전에 요청의 '+detail('d0')+'를 배정합니다.','신규 버전에 요청의 '+detail('d1')+'를 배정합니다.'],
   'nginx-plus':['클라이언트가 NGINX의 서비스 주소로 접속합니다.',last?'B를 정비 대상으로 제외하고 A로 요청을 보냅니다.':'분산 정책에 따라 A를 선택하는 경우입니다.',alt?'점검에 실패한 A를 제외하고 B로 요청을 보냅니다.':'B도 정상 분산 대상입니다. 한 요청에는 한 서버만 선택합니다.'],
   'xc-lb':[alt?'구매 고객이 같은 쇼핑몰에서 주문 내역을 요청합니다.':'구매 고객이 쇼핑몰에서 상품 목록을 요청합니다.','/products에 일치해 클라우드의 상품 서버 풀을 선택합니다.','/orders에 일치해 본사 전산센터의 주문 서버 풀을 선택합니다.'],
   'xc-app-stack':['CI/CD 도구에서 이미지 버전과 대상 사이트를 지정합니다.','시험 지점만 버전 2로 변경합니다. 운영 지점은 기존 버전을 유지합니다.','시험을 마친 이미지를 승인된 운영 지점에 배포합니다.'],
   apm:['사용자 계정과 접속 권한을 확인합니다.','협력사에는 지정한 포털만 제공합니다.','회사 단말 검사를 통과한 직원에게 허용 대역으로 연결되는 VPN을 제공합니다.'],
   'xc-network-connect':['접속한 네트워크의 세그먼트를 구분합니다.','허용된 업무망이 공통 DNS를 이용합니다.','운영망에만 허용된 경로로 DB에 접속합니다.'],
   adsp:['같은 도메인에서 XC가 요청 경로를 확인합니다.','웹 페이지 경로는 데이터센터의 BIG-IP VIP에 전달합니다.','/api 경로는 클러스터의 NGINX 원본 그룹으로 보냅니다.'],
 };
 if(branch[id]){
   const [first,up,down]=branch[id];
   const ingress={
     apm:['협력사 직원이 외부 계정으로 포털에 로그인합니다.','APM이 직원 계정과 회사 지급 단말의 보안 상태를 확인합니다.'],
     'xc-network-connect':['개발 VPC에서 공통 DNS로 질의합니다.',last?'운영 VPC에서도 공통 DNS를 사용합니다.':'운영 VPC에서 전용 DB로 연결을 요청합니다.'],
   }[id];
   const egress={
     apm:['허용된 포털의 응답만 협력사 직원에게 전달합니다.','허용된 업무망에서 온 응답을 VPN으로 직원 단말에 보냅니다.'],
     'xc-network-connect':['공통 DNS의 응답을 개발 VPC로 보냅니다.',last?'공통 DNS의 응답을 운영 VPC로 보냅니다.':'DB 조회 결과가 운영 VPC로 돌아옵니다.'],
   }[id];
   return {1:first,'1a':ingress?.[0],'1b':ingress?.[1],
     '2a':up,'2b':down,3:'선택한 사이트의 파드가 새 버전으로 실행되는지 확인합니다.',
     '3a':src('d0')+'에서 처리한 결과가 '+src('mid')+'에 돌아옵니다.',
     '3b':src('d1')+'에서 처리한 결과가 '+src('mid')+'에 돌아옵니다.',
     '4a':egress?.[0],'4b':egress?.[1],
     4:'선택한 서버의 응답을 기존 클라이언트 연결로 돌려줍니다.',
     H:'A의 연속 실패가 기준에 도달해 새 요청을 보내지 않습니다.'};
 }
 const controls={
   bigiq:['이용자가 BIG-IP의 VIP에 연결합니다.','BIG-IP가 가용한 앱 서버로 연결합니다.','담당자가 템플릿과 장비를 선택합니다.','BIG-IQ가 서비스 설정을 BIG-IP에 배포합니다.','배포 결과와 VIP의 실제 응답을 구분해 확인합니다.'],
   cis:['요청이 클러스터 외부의 BIG-IP에 도착합니다.',alt?'노드 IP와 NodePort로 전달한 뒤 노드가 파드에 연결합니다.':'준비된 파드 IP로 직접 전달합니다.',last?'새 파드가 준비되면 CIS가 변경을 감지합니다.':'CIS가 사용 가능한 엔드포인트를 확인합니다.',last?'BIG-IP의 풀 멤버를 세 개로 갱신합니다.':'CIS가 파드 주소를 BIG-IP에 반영합니다.','동기화 기록과 실제 풀 멤버를 대조합니다.'],
   'nginx-ingress':[alt?'이용자가 결제 경로를 요청합니다.':'웹 브라우저가 주문 페이지를 요청합니다.',alt?'경로 규칙에 따라 결제 파드로 전달합니다.':'주문 서비스에 연결된 파드로 전달합니다.','컨트롤러가 Kubernetes API에서 Ingress 변경을 확인합니다.','NGINX가 새 경로 설정을 적용합니다.','새 규칙의 적용 상태를 확인합니다.'],
   'nginx-azure':['사용자가 NGINXaaS의 공개 주소로 접속합니다.','규칙에 일치하는 Azure 백엔드에 연결합니다.','Azure Monitor에 알림 임계값을 설정합니다.','관리형 서비스에서 성능 지표를 게시합니다.',last?'임계값을 넘어 운영자에게 알림을 보냅니다.':'담당자가 시간대별 성능 지표를 확인합니다.'],
   'xc-client-side-defense':['결제 페이지에 포함한 코드가 브라우저에서 실행됩니다.','스크립트가 외부 도메인과 통신합니다.','기존 승인 목록을 분석 기준으로 사용합니다.','브라우저에서 관찰한 통신 정보를 분석합니다.',alt?'새 목적지와 입력란 접근 내역을 검토합니다.':'외부 통신이 업무에 필요한지 확인합니다.'],
   'xc-customer-edge':['사내 단말이 지점 CE의 내부 VIP로 접속합니다.','현장 CE가 포털 서버로 전달합니다.','콘솔에서 정책을 적용할 지점을 선택합니다.','해당 CE에 공통 기준을 반영합니다.','다른 지점 CE도 설정을 받았는지 확인합니다.'],
   'xc-app-connect':['주문 앱이 재고 서비스 주소를 호출합니다.',last?'상태 점검을 통과한 새 서버 B를 선택한 예입니다.':'기존 재고 서버 A에 연결합니다.','Consul에서 변경된 서비스 목록을 가져옵니다.','부하 분산기에 원본 주소를 반영합니다.','풀에 등록된 서버와 상태 점검 결과를 확인합니다.']
 };
 if(controls[id]){
   const [one,two,A,B,C]=controls[id];
   return {1:one,2:two,3:src('origin')+'에서 '+src('mid')+' 쪽으로 처리 결과를 돌려줍니다.',4:'요청을 시작한 쪽으로 응답을 반환합니다.',A,B,C};
 }

 if(id==='insight'||id==='nginx-console'){
   const big=id==='insight';
   return role(big?'센터 A의 BIG-IP 운영 정보를 수집합니다.':'사내 NGINX 에이전트가 정보를 전송합니다.',
     big?'같은 기간의 센터 B 지표를 수집합니다.':'클라우드 인스턴스의 정보를 같은 콘솔에 모읍니다.',
     big?'센터별 가상 서버 지표를 같은 시간대로 비교합니다.':'운영팀이 두 환경의 성능 지표를 비교합니다.',
     big?'장비 버전별로 업데이트 대상을 분류합니다.':'보안팀이 인증서 상태와 취약점을 확인합니다.');
 }
 const dnsLB=id==='xc-dns-lb';
 if(dnsLB||id==='xc-dns'){
   const dc=dnsLB?(last?'복구 센터':'주 센터'):'서비스';
   const lookup=['클라이언트가 재귀 DNS에 도메인을 질의합니다.','캐시에 유효한 응답이 없어 XC에 주소를 요청합니다.',
     dnsLB?dc+'의 가용한 VIP 주소를 응답합니다.':'권한 DNS가 A 레코드를 반환합니다.','클라이언트가 응답 IP를 받습니다.'];
   const web=['브라우저가 '+dc+' VIP에 새 HTTPS 연결을 맺습니다.','VIP에서 선택한 웹 서버로 전달합니다.',
     '웹 서버가 페이지를 반환합니다.','DNS를 경유하지 않고 브라우저로 응답합니다.'];
   return {...describe(...(last?[...lookup,...web]:alt?web:lookup)),Q:'단말은 DNS에서 받은 IP를 새 연결의 목적지로 사용합니다.'};
 }
 const paths={
   'xc-synthetic-monitoring':[['웹 점검 거점이 HTTPS 요청을 보냅니다.',alt?'HTTP 200이지만 기대한 문구가 없어 실패합니다.':'본문에서 기대한 문구를 확인합니다.'],
     ['같은 거점에서 권한 서버에 직접 질의합니다.',last?'반환된 IP가 기대값과 달라 실패합니다.':'A 레코드가 기대한 IP와 일치합니다.']],
   'xc-overview':[['외부 사용자가 공개 VIP로 접속합니다.','RE가 검사한 요청을 공개 원본으로 보냅니다.','공개 원본이 RE에 응답합니다.','RE가 HTTPS로 사용자에게 전달합니다.'],
     ['내부 사용자가 CE에 게시한 VIP로 접속합니다.','CE가 사내 서버에 요청을 보냅니다.','서버가 같은 지점의 CE에 응답합니다.','지점 내부 경로로 결과를 돌려줍니다.']],
   'ai-security':[['사전 평가에서 확인한 위반 내용을 규칙 생성에 활용합니다.','검토한 규칙을 AI Guardrails에 배포합니다.'],
     ['직원이 외부 AI에 질문을 보냅니다.','연락처를 가리고 허용한 서비스에 전달합니다.','외부 AI가 수정된 질문을 바탕으로 응답합니다.','직원에게 답변을 반환합니다.']],
   'nginx-one':[['구독 범위 안에서 서버용 프록시를 선택합니다.','가상 서버에 NGINX Enterprise를 배포합니다.'],
     [alt?'기존 Ingress 규칙에 맞는 컨트롤러를 선택합니다.':'Gateway API용 Gateway Fabric을 선택합니다.','클러스터에 해당 구성 요소를 배포합니다.']],
   ve:[['외부망 vNIC로 VIP 요청을 수신합니다.',last?'포트 그룹 설정 오류로 업무 서버까지 연결되지 않습니다.':'내부망 vNIC를 통해 업무 서버에 전달합니다.','서버가 VE로 응답합니다.','외부망 연결로 결과를 반환합니다.'],
     ['관리자가 별도 관리망으로 접속합니다.','관리 NIC를 통해 설정 화면을 조회합니다.','VE가 설정 정보를 반환합니다.','관리자가 접속 결과를 확인합니다.']],
   cne:[[alt?'가입자가 사설 주소로 접속합니다.':'외부 사용자가 웹 앱을 호출합니다.',alt?'CNF가 주소를 변환해 외부로 전달합니다.':'BIG-IP Next가 서비스 파드를 선택합니다.',alt?'외부 응답을 CNF에서 받습니다.':'파드에서 처리한 결과를 받습니다.',alt?'변환 정보를 이용해 가입자에게 응답합니다.':'사용자에게 웹 응답을 전달합니다.'],
     ['커널에서 통신 정보를 수집합니다.','연결 지표를 운영 화면에 표시합니다.']],
   ebpf:[['쇼핑몰에서 주문 서비스를 호출합니다.','주문 파드가 재고 파드에 수량을 묻습니다.',last?'재고 응답이 늦어진 구간을 확인합니다.':'재고 파드가 수량을 반환합니다.','주문 결과가 웹 화면으로 돌아옵니다.'],
     ['파드 간 통신을 노드 커널에서 관측합니다.',last?'지연 시각을 애플리케이션 로그와 대조합니다.':'출발지와 목적지의 연결 관계를 확인합니다.']],
   automation:[[last?'DO에서 초기 설정이 실패해 AS3 호출을 보류합니다.':'배포 시스템이 DO로 장비를 초기화합니다.','완료를 확인한 뒤 배포 시스템에서 AS3를 별도로 호출합니다.'],
     ['TS가 장비 통계와 이벤트를 수집합니다.','외부 관제 시스템으로 관측 정보를 보냅니다.']]
 };
 if(paths[id]){
   const [top,bottom]=paths[id];
   return Object.fromEntries(links.map(e=>{
     if(e.raw==='A')return ['A','서비스 경로에서 발생한 통신을 노드 커널에서 관측합니다.'];
     const low=e.a.endsWith('1');
     return [e.raw,(low?bottom:top)[Number(e.raw.slice(-1))-1]];
   }));
 }
 throw Error('Missing step descriptions for '+id);
}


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
   if(k==='bucket')return path('M-29 -20H29L21 24Q0 34 -21 24Z','#f2f7fc',navy,2)+
     path('M-29 -20Q0 -35 29 -20Q0 -5 -29 -20Z',shade,navy,2)+
     path('M-28 -12Q-28 17 0 18Q28 17 28 -12','none',c,1.6)+
     block(-15,-6,30,19,white,2)+label(0,8,'S3',15,c,720);
   if(k==='uag')return rect(-35,-25,70,50,white,navy,5,2)+block(-29,-19,58,24,c,3)+
     label(0,-2,'UAG',15,white,740)+repeat(5,j=>block(-25+8*j,12,5,5,steel,1))+dot(24,14,3,c);
   if(k==='desktop')return rect(-34,-27,68,46,white,navy,4,2)+block(-28,-21,56,32,shade)+
     path('M-12 29H12M0 20V29','none',navy,3)+repeat(4,j=>block(-10+j%2*11,-15+Math.floor(j/2)*11,9,9,c,1));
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
   const at=str.indexOf(' '),key=str.slice(0,at);
   const num=/^([0-9]+[ab]?|[A-Z][1-9]?)$/.test(key)?key:'';
   const t=num?str.slice(at+1):str,pad=num?27:0,sz=Math.min(size,(max-pad)/units(t));
   const w=units(t)*sz+pad;
   return '<g data-marker="'+num+'" transform="translate('+x+' '+y+') rotate('+angle+')">'+
     block(-w/2-3,-11,w+6,22,white,4)+
     (num?dot(10-w/2,0,10,c)+label(10-w/2,4,num,num.length===1?13:11,white,760):'')+
     label(pad/2,sz*.34,t,sz.toFixed(2),ink,610)+'</g>';
 }
 // A numbered exchange drives the drawing, phone view and step list together.
 const detailedIds=new Set(['ltm','dns','local-api','awaf','cgnat','pem','cnf','dhd','nginx-gateway','ai-guardrails','rseries','k8s','xc-mobile-app-shield','xc-waap','xc-api-security']);
 const routeArrow=arrow;
 function detail(p,i,compact){
   const {id,brochure:d}=p,[mode,note]=d.modes[i],accent=palette[p.category];
   const line='#d7e0e9',teal='#007758',pur='#593ba9',fog='#f3f7fb',amber='#965510';
   const steps=[],panels=[],keys=new Set(),routes=new Set(),art=[];
   const box=(...args)=>art.push(rect(...args));
   const txt=(...args)=>art.push(label(...args));
   const circle=(...args)=>art.push(dot(...args));
   const stroke=(commands,c=blue,sw=2,dash=false)=>art.push(path(commands,'none',c,sw)
     .replace('<path ','<path stroke-linecap="round" '+(dash?'stroke-dasharray="6 5" ':'')));
   const flow=(key,s)=>'<g data-flow="'+key+'">'+s+'</g>';
   function arrow(points,c=blue,dash=false,key=''){
     if(key)routes.add(key);
     const s=routeArrow(points,c,dash);
     art.push(key?flow(key,s):s);
   }
   function step(key,title,source,target,text,x,y,c=blue){
     if(!/^(?:[0-9]+[ab]?|[A-Z][1-9]?)$/.test(key)||keys.has(key)||!title||!source||!target||!text)
       throw Error('Invalid diagram step '+id+' / '+mode+' / '+key);
     keys.add(key);
     const route=source===target?source:source+' → '+target;
     steps.push({key,title,source,target,text,route,c});
     const marker=dot(x,y,11,c)+label(x,y+4,key,key.length===1?13:12,white,750)+label(x+17,y+5,title,15,c,690,'start');
     art.push(flow(key,'<g data-marker="'+key+'">'+marker+'</g>'));
   }
   function head(x,y,w,title,c=accent){
     box(x,y,w,43,c,c,10);box(x,y+25,w,18,c,c,0);
     art.push(fit(x+16,y+28,title,19,white,730,w-26,'start'));
   }
   function pane(x,y,w,title,rows,c=accent){
     panels.push({title,rows,c});
     box(x,y,w,50+rows.length*53,white,c,11);
     head(x,y,w,title,c);
     rows.forEach(([k,v],j)=>{
       const yy=y+70+53*j;
       if(j)stroke('M'+(x+13)+' '+(yy-25)+'h'+(w-26),line,1);
       const left=Math.min(w*.48,units(k)*16+3);
       art.push(fit(x+15,yy+6,k,16,c,700,left,'start'),fit(x+w-15,yy+6,v,15,ink,530,w-left-39,'end'));
     });
   }
   function card(x,y,w,title,desc,c=blue,icon='srv',bg=white){
     const kind={srv:'server',ops:'chart',guard:'shield',app2:'cube',stop:'deny'}[icon]||icon;
     box(x,y,w,78,bg,c,10,1.45);
     if(kind)art.push(glyph(x+27,y+39,kind,30,c));
     const offset=kind?x+52:x+w/2, width=w-(kind?60:14), anchor=kind?'start':'middle';
     art.push(fit(offset,y+32,title,17,c,740,width,anchor),fit(offset,y+56,desc,14,gray,510,width,anchor));
   }
   function strip(x,y,w,t,c=gray){
     box(x,y,w,36,fog,fog,7);
     art.push(fit(x+w/2,y+24,t,15,c,610,w-16));
   }
   function finish(height){
     for(const k of keys)if(!routes.has(k))throw Error('Missing diagram link '+id+' / '+mode+' / '+k);
     for(const k of routes)if(!keys.has(k))throw Error('Unnumbered link '+id+' / '+mode+' / '+k);
     const description=[mode,note,...steps.map(s=>s.key+' '+s.title+' · '+s.route)].join(' ');
     const svg=(type,w,h,body)=>'<svg class="map-'+type+' map-detailed" viewBox="0 0 '+w+' '+h+
       '" role="img" aria-label="'+esc(description)+'" xmlns="http://www.w3.org/2000/svg">'+body+'</svg>';
     const wide=svg('wide',1000,height,art.join(''));
     // On narrow screens keep the decision criteria and draw one exchange per row.
     const mobile=[];
     let y=6;
     for(const {title,rows,c} of panels){
       mobile.push(rect(6,y,348,40+rows.length*28,white,line,9),block(6,y,348,32,c,9),block(6,y+20,348,12,c,0),
         fit(19,y+22,title,15,white,720,321,'start'));
       y+=32;
       for(const [k,v] of rows){
         const width=Math.min(148,units(k)*13+6);
         mobile.push(fit(19,y+21,k,13,c,690,width,'start'),fit(340,y+21,v,13,ink,550,311-width,'end'));
         y+=28;
       }
       y+=15;
     }
     if(!panels.length){
       mobile.push(block(6,y,348,32,fog,6),fit(180,y+22,p.name+'   ·   '+mode,15,accent,730,329));
       y+=39;
     }
     for(const {key,title,source,target,c} of steps){
       const badge='<g data-marker="'+key+'">'+dot(24,y+27,13,c)+label(24,y+31,key,12,white,760)+'</g>';
       mobile.push(flow(key,block(6,y,348,54,white)+badge+
         fit(48,y+18,title,14,c,710,296,'start')+
         fit(48,y+41,source,13,ink,570,124,'start')+
         routeArrow([[177,y+36],[210,y+36]],c,/^[A-Z]$/.test(key))+
         fit(218,y+41,target,13,ink,570,127,'start')));
       y+=55;
       mobile.push(block(10,y,340,1,line,0));y+=2;
     }
     const narrow=svg('small',360,y+3,mobile.join(''));
     return compact==='scene'?{html:wide+narrow,steps}:compact?narrow:wide+narrow;
   }

   if(id==='ltm'){
     const swapped=i===2,failed=i===1,active=swapped?'B':'A',peer=swapped?'A':'B';
     const host='BIG-IP '+active,server=failed?'WEB 02':'WEB 01',yy=failed?189:90;
     card(10,115,179,'웹 브라우저','198.51.100.25',blue,'app');
     pane(315,18,371,host+'   ·   Active',[
       ['가상 서버','192.0.2.10:443'],['Client SSL','앞단 TLS 종료'],
       ['서버 선택','정상 멤버 중 순환 분산'],['Server SSL · SNAT','TLS  ·  10.0.0.5']
     ]);
     txt(898,35,'웹 서버 풀',17,teal,730);
     for(let j=0;j<3;j++){
       const down=j===0&&failed,chosen=j===Number(failed);
       card(808,51+j*99,182,'WEB 0'+(j+1),down?'점검 실패 · 제외':chosen?'정상 · 선택':'정상 · 후보',
         down?red:chosen?teal:gray,down?'stop':'srv',chosen?'#eaf8f1':fog);
     }
     arrow([[189,137],[314,137]],blue,false,'1');
     arrow([[687,yy-12],[807,yy-12]],teal,false,'2');
     arrow([[807,yy+12],[687,yy+12]],teal,false,'3');
     arrow([[314,172],[189,172]],blue,false,'4');
     step('1','HTTPS','웹 브라우저',host,
       swapped?'A의 장애로 B가 트래픽 그룹을 인계받아 같은 VIP 192.0.2.10:443에서 새 연결을 받습니다.':'브라우저가 VIP 192.0.2.10:443에 접속하면 장비 A가 앞단 TLS 연결을 맺습니다.',204,116);
     step('2','새 연결',host,server,
       (failed?'점검에 실패한 WEB 01을 제외하고 WEB 02를 선택합니다.':'정상 멤버 중 순환 분산으로 WEB 01을 선택한 예입니다.')+' 출발지를 10.0.0.5로 변환해 별도의 TLS 연결을 맺습니다.',704,yy-34,teal);
     step('3','서버 응답',server,host,'장비 '+active+'가 '+server+'에서 SNAT 주소로 보낸 응답을 받습니다.',704,yy+36,teal);
     step('4','응답',host,'웹 브라우저','장비 '+active+'가 브라우저와 맺은 TLS 연결로 응답합니다. 브라우저에는 같은 VIP가 보입니다.',204,193);
     arrow([[500,345],[500,282]],pur,true);
     txt(518,319,swapped?'트래픽 그룹 인계':'HA 상태 확인',15,pur,670,'start');
     card(315,345,371,'BIG-IP '+peer+'   ·   '+(swapped?'장애':'Standby'),
       swapped?'직전 VIP 소유 장비':'같은 트래픽 그룹의 대기 장비',swapped?red:gray);
     strip(9,271,238,'구성 예시 · TLS 재암호화');strip(9,315,238,'출발지 주소 변환 사용');
     return finish(430);
   }
   if(id==='dns'){
     const fail=i===1,ip=fail?'192.0.2.20':'192.0.2.10',dc=fail?'복구 센터':'주 센터';
     card(12,108,167,'브라우저','신규 접속',blue,'app');
     card(303,108,186,'재귀 DNS','캐시 미스',blue,'srv');
     pane(650,13,338,'BIG-IP DNS   ·   GSLB',[['Wide IP','www.gslb.example.com'],['풀 선택','우선순위와 가용 상태'],['응답 VIP',ip]]);
     strip(12,26,477,'상위 권한 DNS의 별칭 응답을 받은 뒤의 흐름',blue);
     for(let j=0;j<2;j++){
       const x=480+j*270,live=j===Number(fail);
       card(x,308,240,j?'복구 센터 · LTM':'주 센터 · LTM',(j?'192.0.2.20':'192.0.2.10')+
         (live?'  ·  선택':fail?'  ·  장애':'  ·  대기'),live?teal:fail?red:gray);
       arrow([[x+120,307],[x+120,263],[700+j*170,263],[700+j*170,224]],pur,true);
     }
     txt(809,247,'센터 상태 정보',14,pur);
     arrow([[180,129],[302,129]],blue,false,'1');
     arrow([[490,129],[649,129]],blue,false,'2');
     arrow([[649,166],[490,166]],blue,false,'3');
     arrow([[302,166],[180,166]],blue,false,'4');
     arrow(fail?[[96,187],[96,284],[830,284],[830,307]]:[[96,187],[96,284],[447,284],[447,349],[479,349]],teal,false,'5');
     step('1','주소 조회','브라우저','재귀 DNS','브라우저가 www.example.com의 주소를 요청합니다. 유효한 캐시가 없는 경우입니다.',196,108);
     step('2','Wide IP 질의','재귀 DNS','BIG-IP DNS','재귀 DNS가 상위 권한 서버에서 받은 별칭을 따라 www.gslb.example.com을 질의합니다.',513,108);
     step('3','주소 반환','BIG-IP DNS','재귀 DNS',(fail?'주 센터 장애를 확인한 뒤 복구 센터':'우선순위가 높은 정상 주 센터')+'의 VIP 주소('+ip+')를 반환합니다.',513,187);
     step('4','VIP 응답','재귀 DNS','브라우저','재귀 DNS가 선택한 센터의 주소를 브라우저에 돌려줍니다.',196,187);
     step('5','선택한 VIP로 직접 HTTPS 연결','브라우저',dc+' LTM','브라우저가 '+dc+'의 VIP 주소('+ip+')로 직접 연결합니다. HTTPS 트래픽은 BIG-IP DNS를 거치지 않습니다.',122,259,teal);
     return finish(403);
   }

   if(id==='local-api'){
     const block=i===1,le='Local Edition';
     card(12,76,177,'모바일 앱','API 호출',blue,'app');
     pane(323,12,354,'BIG-IP   ·   API 가상 서버',[
       ['처리 기준',block?'경로와 메서드 차단 규칙':'기존 전달 정책'],
       ['신규 요청',block?'BIG-IP에서 차단':'API 서버로 전달'],
       ['수집 경로','내부 TLS 로깅 가상 서버']
     ]);
     card(809,76,179,'API 서버',block?'요청 미도달':'정상 처리',block?gray:teal,'srv',block?fog:white);
     arrow([[190,95],[322,95]],blue,false,'1');
     step('1','HTTPS','모바일 앱','BIG-IP',block?'차단 설정을 반영한 뒤 대상 경로와 메서드로 API를 호출합니다.':'모바일 앱이 BIG-IP의 API 가상 서버에 HTTPS 요청을 보냅니다.',209,73);
     if(block){
       arrow([[322,135],[190,135]],red,false,'2');
       step('2','차단 응답','BIG-IP','모바일 앱','BIG-IP가 요청을 차단하므로 API 서버에는 해당 요청이 도착하지 않습니다.',209,157,red);
       stroke('M678 111H739',red,2,true);
       stroke('M736 103L751 118M751 103L736 118',red,3);
       txt(742,145,'전달 중단',15,red);
     }else{
       arrow([[678,95],[808,95]],teal,false,'2');
       step('2','전달','BIG-IP','API 서버','기존 가상 서버의 전달 정책에 따라 API 서버로 요청을 보냅니다.',697,73,teal);
       arrow([[808,135],[678,135]],teal,false,'3');
       step('3','응답','API 서버','BIG-IP','API 서버가 처리 결과를 BIG-IP에 반환합니다.',697,157,teal);
       arrow([[322,135],[190,135]],blue,false,'4');
       step('4','응답','BIG-IP','모바일 앱','BIG-IP가 앱에 응답합니다. Local Edition은 이 요청과 응답을 중계하지 않습니다.',209,157);
     }
     card(306,305,388,'API Security Local Edition',block?'등록된 API에 차단 설정 요청':'HTTP 메타데이터 수집과 분석',pur,'ops','#f8f5ff');
     arrow([[384,222],[384,304]],blue,true,'A');
     step('A','HTTP 메타데이터 · TLS','BIG-IP','수집기','BIG-IP가 내부 TLS 로깅 가상 서버를 통해 수집기의 TCP 6514로 HTTP 메타데이터를 보냅니다.',134,254);
     txt(151,284,'BIG-IP → 수집기  /  TCP 6514',15,gray,520,'start');
     if(block){
       card(816,305,172,'운영자','차단 대상 지정',pur,'user');
       arrow([[815,344],[695,344]],pur,true,'B');
       step('B','지정','운영자',le,'운영자가 인벤토리에서 차단할 API 경로와 HTTP 메서드를 지정합니다.',719,325,pur);
       arrow([[613,304],[613,222]],pur,true,'C');
       step('C','관리 API · 정책 반영',le,'BIG-IP','Local Edition이 BIG-IP 관리 API의 TCP 443으로 차단 설정을 요청합니다. 설정 반영 후 새 요청으로 확인합니다.',643,254,pur);
       txt(660,284,'Local Edition → BIG-IP  /  TCP 443',15,gray,520,'start');
     }else{
       card(816,305,172,'인벤토리','경로 · 메서드',pur,'file');
       arrow([[695,344],[815,344]],pur,true,'B');
       step('B','분류',le,'인벤토리','수집한 메타데이터에서 API 경로와 메서드를 구분해 인벤토리에 반영합니다.',719,325,pur);
       txt(660,259,'관리 연결 미사용',15,gray,670,'start');
       txt(660,284,'발견 시 TCP 443 연결은 선택 사항',15,gray,520,'start');
     }
     strip(12,401,976,block?'1.3.0   ·   두 모드 모두 엔드포인트 전체 차단 가능   |   OpenAPI 검증은 Advanced 모드에서만 지원':'1.3.0   ·   기본 API 발견에는 BIG-IP WAF 정책이 필요하지 않습니다.',pur);
     return finish(456);
   }
   if(id==='awaf'){
     const block=i===1,waf='F5 WAF for BIG-IP';
     card(10,99,175,'주문 앱','입력 길이 초과',blue,'app');
     pane(310,10,380,waf,[
       ['정책 모드',block?'Blocking':'Transparent'],
       ['위반별 설정','입력 길이 초과 · 차단 설정'],
       ['적용 상태','해당 항목의 적용 유예 종료'],
       ['처리 결과',block?'요청 차단 · 위반 기록':'서버 전달 · 위반 기록']
     ]);
     card(814,99,176,'주문 서버',block?'요청 미도달':'주문 처리',block?gray:teal,'srv',block?fog:white);
     arrow([[186,119],[309,119]],blue,false,'1');
     step('1','주문 요청','주문 앱',waf,'주문 앱이 정책에서 정한 입력 길이를 초과한 요청을 보냅니다.',202,96);
     if(block){
       arrow([[309,155],[186,155]],red,false,'2');
       step('2','차단 응답',waf,'주문 앱','차단 모드에서 해당 위반의 차단 설정이 적용돼 주문 서버로 요청을 보내지 않습니다.',202,178,red);
       stroke('M691 138H744',red,2,true);
       stroke('M740 130L756 146M756 130L740 146',red,3);
       txt(752,169,'전달 중단',15,red);
     }else{
       arrow([[691,119],[813,119]],teal,false,'2');
       step('2','전달',waf,'주문 서버','탐지 모드에서는 길이 위반을 확인해도 주문 서버에 요청을 전달합니다.',708,96,teal);
       arrow([[813,155],[691,155]],teal,false,'3');
       step('3','응답','주문 서버',waf,'주문 서버가 요청을 처리하고 결과를 BIG-IP에 반환합니다.',708,178,teal);
       arrow([[309,155],[186,155]],blue,false,'4');
       step('4','주문 응답',waf,'주문 앱','주문 앱은 주문 서버에서 처리한 결과를 받습니다.',202,178);
     }
     card(10,334,219,'정책 관리자','입력 길이 기준 설정',pur,'user');
     arrow([[230,371],[261,371],[261,245],[309,245]],pur,true,'A');
     step('A','정책 적용','정책 관리자',waf,'입력 길이 기준과 위반별 차단 설정을 지정하고 정책 모드와 적용 유예 상태를 확인합니다.',117,288,pur);
     card(326,334,348,'보안 이벤트','위반 항목 · 정책 모드 · 처리 결과',pur,'file');
     arrow([[500,273],[500,333]],pur,true,'B');
     step('B','로그 기록',waf,'보안 이벤트','위반 로그를 켠 구성에서 길이 위반 항목과 요청 처리 결과를 기록합니다.',526,303,pur);
     card(807,334,183,'운영 담당자','오탐 확인',pur,'ops');
     arrow([[675,372],[806,372]],pur,true,'C');
     step('C','검토','보안 이벤트','운영 담당자','운영 담당자가 위반 기록과 서버 수신 내역을 대조해 정상 주문의 오탐 여부를 검토합니다.',702,351,pur);
     return finish(428);
   }
   if(id==='cgnat'){
     const nat64=i===1,proto=nat64?'IPv6':'IPv4',nat='BIG-IP CGNAT';
     const client=nat64?'2001:db8::25':'10.0.0.25',dst=nat64?'64:ff9b::c000:20a':'192.0.2.10';
     if(nat64){
       card(12,9,210,'IPv6 단말','AAAA 질의',blue,'user');
       card(464,9,181,'DNS64','주소 합성',pur,'srv');
       txt(818,36,'IPv4 대상 192.0.2.10',16,gray);
       txt(818,64,'합성 주소 '+dst,16,pur);
     }else{
       strip(12,25,976,'주소와 포트를 함께 변환하는 예시   ·   공인 IPv4 주소를 공유해도 각 연결의 매핑 정보는 구분됩니다.',blue);
     }
     pane(12,113,279,'가입자 측   ·   '+proto,[['출발지',client],['출발지 포트','51000'],['목적지',dst],['목적지 포트','443']],blue);
     pane(709,113,279,'서버 측   ·   IPv4',[['출발지','203.0.113.9'],['출발지 포트','32001'],['목적지','192.0.2.10'],['목적지 포트','443']],teal);
     card(406,206,188,nat,nat64?'NAT64':'NAT44',red,'app2');
     arrow([[292,225],[405,225]],blue,false,'1');
     step('1',proto,proto+' 단말',nat,nat64?'단말이 DNS64에서 받은 합성 주소의 443번 포트에 접속합니다.':'사설 IPv4 주소를 쓰는 단말이 192.0.2.10의 443번 포트에 접속합니다.',307,203);
     arrow([[595,225],[708,225]],teal,false,'2');
     step('2','IPv4',nat,'IPv4 서버','출발지를 203.0.113.9의 32001번 포트로 바꾸고 '+(nat64?'합성 주소에서 추출한 IPv4 서버 주소로 전달합니다.':'기존 IPv4 목적지로 전달합니다.'),609,203,teal);
     arrow([[708,265],[595,265]],teal,false,'3');
     step('3','응답','IPv4 서버',nat,'서버는 변환된 공인 IPv4 주소와 포트로 응답합니다.',609,287,teal);
     arrow([[405,265],[292,265]],blue,false,'4');
     step('4','역변환',nat,proto+' 단말','CGNAT가 연결 매핑을 조회해 '+proto+' 단말의 51000번 포트로 응답을 돌려보냅니다.',307,287);
     if(nat64){
       arrow([[223,29],[463,29]],pur,true,'A');
       step('A','이름 조회','IPv6 단말','DNS64','서비스 연결에 앞서 단말이 DNS64에 서버 이름의 AAAA 레코드를 질의합니다.',261,15,pur);
       arrow([[463,64],[223,64]],pur,true,'B');
       step('B','합성 주소','DNS64','IPv6 단말','서버에 IPv4 주소만 있어 DNS64가 64:ff9b::/96 접두어와 IPv4 주소를 조합한 AAAA 응답을 보냅니다.',261,83,pur);
     }
     strip(12,391,976,'요청 방향의 주소를 표시했습니다. 응답 목적지 203.0.113.9의 32001번 포트를 단말 '+client+'의 51000번 포트로 되돌립니다.',navy);
     return finish(440);
   }
   if(id==='pem'){
     const opt=i===1,pem='BIG-IP PEM';
     card(20,17,269,'RADIUS 회계 정보','가입자 식별값 · IP 주소',pur,'user');
     card(700,17,274,'정책 서버  ·  PCRF','Gx로 정책 연동한 예',pur,'file');
     strip(330,24,330,'가입자 세션 및 정책 정보',pur);
     pane(287,150,417,pem,[
       ['세션 확인','가입자 주소와 식별 정보 대조'],
       ['서비스 분류',opt?'신청한 서비스와 일치':'일반 웹 통신'],
       ['적용 정책',opt?'지정 경로 선택':'기본 대역폭 정책'],
       ['전달 대상',opt?'부가 서비스 장비':'인터넷']
     ]);
     card(8,250,166,'가입자 단말','업무 요청',blue,'user');
     arrow([[175,289],[286,289]],blue,false,'1');
     step('1','새 연결','가입자 단말',pem,'PEM이 가입자 세션을 확인한 뒤 새 연결의 서비스 분류와 가입자의 정책을 대조합니다.',192,268);
     for(let j=0;j<2;j++){
       const y=179+j*135,active=j===i;
       card(801,y,190,j?'부가 서비스':'인터넷',(j?'처리 장비':'기본 경로')+(active?' · 선택':''),active?teal:gray,'srv',active?white:fog);
       if(active){
         arrow([[705,y+39],[800,y+39]],teal,false,'2');
         step('2','전달',pem,opt?'부가 서비스 장비':'인터넷',opt?'가입자가 신청한 부가 서비스와 일치하는 흐름만 지정한 장비로 보냅니다.':'일반 웹 통신에 기본 대역폭 정책을 적용하고 인터넷으로 전달합니다.',718,y+18,teal);
       }
     }
     arrow([[290,77],[403,77],[403,148]],pur,true,'A');
     step('A','세션 정보 연결','RADIUS 회계 정보',pem,'RADIUS 회계 메시지에서 얻은 식별값과 IP 주소를 가입자 세션에 연결합니다.',219,120,pur);
     arrow([[699,77],[585,77],[585,148]],pur,true,'B');
     step('B','정책 수신','정책 서버 · PCRF',pem,'Gx 연동을 구성한 예시입니다. PEM이 PCRF에서 가입자에게 적용할 정책을 받습니다.',606,120,pur);
     return finish(426);
   }
   if(id==='cnf'){
     const changed=i===1,tmm='TMM 프록시 파드',ctl='BIG-IP Controller',compiler='방화벽 정책 컴파일러';
     box(9,8,982,163,'#f6f4ff','#d4ccec');
     txt(30,42,'OpenShift  ·  CNFs 2.2 관리 영역',18,pur,720,'start');
     card(29,65,210,'Kubernetes API',changed?'방화벽 CR 갱신':'기존 정책',pur,'file');
     card(353,65,231,ctl,'리소스 변경 감지',pur,'ops');
     card(702,65,267,compiler,'규칙을 BLOB으로 변환',pur,'guard');
     txt(22,230,'가입자 트래픽',17,navy,730,'start');
     card(12,283,181,'가입자 단말','신규 연결',blue,'user');
     pane(324,244,352,tmm,[['방화벽 정책',changed?'변경 반영 완료':'기존 정책'],['일치 규칙',changed?'제한 대상 차단':'서비스 허용']]);
     card(805,283,182,'통신 서비스',changed?'패킷 미도달':'요청 수신',changed?gray:teal);
     arrow([[194,310],[323,310]],blue,false,'1');
     step('1','패킷','가입자 단말',tmm,changed?'변경 반영 후 새 연결이 차단 규칙과 일치해 TMM에서 패킷 처리를 중단합니다.':'TMM 프록시 파드가 가입자 패킷을 받고 적용 중인 방화벽 정책을 확인합니다.',212,290);
     if(changed){
       stroke('M677 321H749',red,2,true);
       stroke('M742 312l18 18M742 330l18-18',red,3);
       txt(744,357,'전달 중단',15,red);
       arrow([[239,104],[352,104]],pur,true,'A');
       step('A','알림','Kubernetes API',ctl,'컨트롤러가 Kubernetes API에서 방화벽 사용자 정의 리소스(CR)의 변경을 감지합니다.',257,83,pur);
       arrow([[584,104],[701,104]],pur,true,'B');
       step('B','규칙',ctl,compiler,'컨트롤러가 변경된 규칙을 반영하고 컴파일러가 이를 패킷 조회에 적합한 바이너리 형식(BLOB)으로 변환합니다.',600,83,pur);
       arrow([[835,144],[835,207],[513,207],[513,243]],pur,true,'C');
       step('C','컴파일 결과 전달',compiler,tmm,'컴파일 결과를 받은 TMM 프록시 파드가 변경된 규칙을 패킷 처리에 사용합니다.',602,187,pur);
     }else{
       arrow([[677,310],[804,310]],teal,false,'2');
       step('2','전달',tmm,'통신 서비스','허용 규칙에 일치한 패킷을 통신 서비스로 보냅니다.',698,290,teal);
       arrow([[804,345],[677,345]],teal,false,'3');
       step('3','응답','통신 서비스',tmm,'통신 서비스가 TMM 프록시 파드로 응답을 보냅니다.',698,368,teal);
       arrow([[323,345],[194,345]],blue,false,'4');
       step('4','응답',tmm,'가입자 단말','TMM이 가입자 단말에 응답을 전달합니다. 컨트롤러는 이 응답을 중계하지 않습니다.',212,368);
     }
     return finish(422);
   }
   if(id==='dhd'){
     const reroute=i===1,dhd='현장 DHD';
     panels.push({title:'DDoS Hybrid Defender',c:accent,rows:[['상위망 정제',reroute?'정제 적용':'전환 대기'],[dhd,reroute?'정제 후 유입 검사':'인라인 검사']]});
     box(414,9,573,333,'#f6f9fc',line);
     txt(440,43,'고객 네트워크',17,blue,720,'start');
     card(13,204,171,'인터넷','서비스 요청',blue,'app');
     card(230,30,175,'상위망 정제',reroute?'정제 적용':'전환 대기',reroute?pur:gray,'guard');
     card(441,204,232,dhd,reroute?'정제 후 유입 검사':'인라인 검사',red,'guard');
     card(798,204,169,'업무 서버','허용 요청 수신',teal);
     if(reroute){
       arrow([[98,203],[98,69],[229,69]],blue,false,'1');
       step('1','우회','인터넷','상위망 정제','경로 전환 후 서비스 요청은 고객 회선에 도착하기 전에 상위망 정제 서비스를 거칩니다.',122,49);
       arrow([[316,109],[316,242],[440,242]],teal,false,'2');
       step('2','정제 트래픽','상위망 정제',dhd,'상위망에서 정제한 트래픽을 고객 네트워크로 보내 현장 DHD가 다시 검사합니다.',329,218,teal);
     }else{
       arrow([[185,242],[440,242]],blue,false,'1');
       step('1','기존 인터넷 회선','인터넷',dhd,'기존 인터넷 회선으로 들어오는 트래픽을 인라인 구성의 현장 DHD가 검사합니다.',231,220);
     }
     const delivery=reroute?'3':'2';
     arrow([[674,242],[797,242]],teal,false,delivery);
     step(delivery,'전달',dhd,'업무 서버','현장 DHD가 허용한 요청이 업무 서버까지 도착했는지 서버 수신 기록으로 확인합니다.',689,223,teal);
     if(reroute){
       arrow([[556,203],[556,69],[406,69]],pur,true,'A');
       step('A','임계값 도달 · 전환 요청',dhd,'상위망 정제','사전 연동한 정제 서비스로 전환 신호를 보냅니다. 경로 전환은 연동 조건에 따라 수동 또는 자동으로 진행합니다.',585,75,pur);
     }
     strip(439,295,524,'업무 서버까지 전달된 요청을 서버 수신 기록으로 확인',teal);
     return finish(358);
   }

   if(id==='nginx-gateway'){
     const review=i===1,split=i===2,target=split?'v2':'v1',y=split?312:193;
     txt(14,25,'설정 관리',16,pur,740,'start');
     txt(113,25,'Kubernetes Gateway API',15,gray,550,'start');
     card(14,41,250,'HTTPRoute  ·  개발팀',i?'backendRefs  ·  v1과 v2':'backendRefs  ·  v1',pur,'file');
     card(376,41,252,'Gateway Fabric','컨트롤러  ·  참조 확인',pur,'ops');
     card(741,41,245,'HTTPRoute 상태','참조한 서비스 확인',pur,'file');
     arrow([[265,82],[375,82]],pur,true,i?'A':'');
     arrow([[629,82],[740,82]],pur,true,review?'B':split?'C':'');
     stroke('M14 159H467 M688 159H986',line,1);
     txt(14,185,'서비스 요청',16,teal,740,'start');
     card(14,251,177,'검색 이용자','공용 접속 주소',review?gray:blue,'app',review?fog:white);
     if(review){
       txt(575,159,'경로 참조 검토',15,pur,670);
       pane(326,189,309,'NGINX   ·   요청 처리',[['경로','/search'],['검토 대상','v1과 v2 서비스'],['요청 전송','검토 화면에서 생략']],gray);
     }else{
       arrow([[499,120],[499,188]],pur,true,split?'B':'');
       pane(326,189,309,'NGINX   ·   요청 처리',[['경로','/search'],['가중치',split?'v1 대 v2  ·  9 대 1':'v1 단독'],['이번 요청',target+' 파드']]);
       arrow([[192,269],[325,269]],blue,false,'1');
       arrow([[325,310],[192,310]],blue,false,'4');
       arrow([[636,y+28],[766,y+28]],teal,false,'2');
       arrow([[766,y+61],[636,y+61]],teal,false,'3');
       step('1','검색 요청','검색 이용자','NGINX','이용자가 공용 접속 주소로 /search 요청을 보냅니다.',210,248);
       step('2',split?'가중치 선택':'기존 경로','NGINX','검색 서비스 '+target,split?'두 서비스에 9 대 1의 가중치를 적용하고 이번 요청은 v2 파드로 보냅니다.':'현재 경로가 참조하는 v1 서비스의 파드로 요청을 보냅니다.',652,y+8,teal);
       step('3','응답','검색 서비스 '+target,'NGINX',target+' 파드가 검색 결과를 NGINX로 보냅니다.',652,y+82,teal);
       step('4','응답','NGINX','검색 이용자','NGINX가 검색 결과를 이용자에게 전달합니다.',210,332);
     }
     for(let j=0;j<2;j++){
       const live=!review&&j===Number(split),v='v'+(j+1);
       const status=review?'참조 확인':split?['90%','10%'][j]:['100%','경로 미등록'][j];
       card(767,193+j*119,219,'검색 서비스 '+v,v+' 파드  ·  '+status,live?teal:review?pur:gray,'app2',live?'#eaf8f1':fog);
     }
     if(i){
       step('A','경로 변경','HTTPRoute','Gateway Fabric','개발팀이 HTTPRoute의 backendRefs에 두 검색 서비스를 지정합니다.',280,60,pur);
       if(split)step('B','설정 반영','Gateway Fabric','NGINX','컨트롤러가 서비스별 가중치를 포함한 경로 설정을 NGINX에 반영합니다.',522,153,pur);
       step(review?'B':'C','검증 결과','Gateway Fabric','HTTPRoute 상태','운영팀이 경로 상태에서 연결 여부와 백엔드 서비스 참조 결과를 확인합니다.',646,60,pur);
     }else{
       txt(320,65,'경로 확인',15,pur,670);
       txt(684,65,'검증 결과',15,pur,670);
       txt(568,158,'설정 반영',15,pur,670);
     }
     txt(14,423,review?'점선은 경로 변경과 상태 보고를 나타냅니다. 실제 요청 분배는 일부 전환에서 확인합니다.':'점선은 설정 변경과 상태 보고, 실선은 한 건의 요청과 응답을 나타냅니다.',15,gray,550,'start');
     return finish(441);
   }
   if(id==='ai-guardrails'){
     const input=i===1,output=i===2,mask=i===3,blocked=input||output;
     const result=['답변 전달','입력 거부','출력 거부','수정 답변'][i];
     const outColor=input?gray:output?red:mask?amber:teal;
     card(12,70,176,'상담 이용자','질문 입력',blue,'user');
     pane(325,25,350,'상담 앱   ·   호출 제어',[['모델 호출',input?'입력 차단으로 생략':'입력 허용 후 호출'],['이용자에게 전달',blocked?result+' 안내':mask?'민감정보를 가린 답변':'검사를 통과한 답변']]);
     card(812,70,176,'언어 모델',input?'호출 없음':'답변 생성',input?gray:teal,input?'stop':'app2',input?fog:white);
     box(12,279,976,140,'#f6f4ff','#cec4ec',13);
     txt(34,309,'AI Guardrails   ·   Scans API',18,pur,740,'start');
     txt(963,309,'앱이 보낸 텍스트를 검사하고 결과 반환',15,pur,550,'end');
     card(30,324,440,'입력 검사',input?'질문이 입력 정책을 위반했습니다.':'질문이 입력 정책을 통과했습니다.',input?red:teal,input?'stop':'guard');
     card(530,324,440,'출력 검사',['생성한 답변이 출력 정책을 통과했습니다.','모델을 호출하지 않아 답변 검사를 생략합니다.','모델이 생성한 답변이 출력 정책을 위반했습니다.','답변에서 가림 처리할 민감정보를 확인했습니다.'][i],outColor,output?'stop':'guard',input?fog:white);
     arrow([[189,89],[324,89]],blue,false,'1');
     arrow([[353,182],[353,277]],pur,false,'2');
     arrow([[447,277],[447,182]],input?red:teal,false,'3');
     step('1','사용자 질문','상담 이용자','상담 앱','이용자가 상담 앱에 질문을 입력합니다.',205,67);
     step('2','질문 검사','상담 앱','입력 검사','상담 앱이 모델을 호출하기 전에 Scans API로 질문을 검사합니다.',235,220,pur);
     step('3',input?'차단':'허용','입력 검사','상담 앱',input?'입력 정책 위반 결과를 받은 앱이 모델 호출을 중단합니다.':'앱이 입력 검사 결과를 확인하고 모델 호출을 허용합니다.',374,249,input?red:teal);
     if(input){
       txt(743,113,'호출 생략',15,gray,600);
       txt(740,236,'출력 검사 생략',15,gray);
     }else{
       arrow([[676,89],[811,89]],teal,false,'4');
       arrow([[811,132],[676,132]],teal,false,'5');
       arrow([[553,182],[553,277]],pur,false,'6');
       arrow([[663,277],[663,182]],outColor,false,'7');
       step('4','모델 호출','상담 앱','언어 모델','상담 앱이 검사를 통과한 질문을 언어 모델에 보냅니다.',693,67,teal);
       step('5','생성 답변','언어 모델','상담 앱','언어 모델이 생성한 답변을 앱에 돌려줍니다.',693,153,teal);
       step('6','답변 검사','상담 앱','출력 검사','이용자에게 응답하기 전에 앱이 Scans API로 답변을 검사합니다.',573,220,pur);
       step('7',output?'차단':mask?'마스킹':'허용','출력 검사','상담 앱',output?'출력 정책을 위반한 답변은 앱이 전달하지 않습니다.':mask?'가림 처리를 지원하는 정책에서 앱이 검사 결과에 따라 민감정보를 가립니다.':'앱이 출력 검사 결과를 확인하고 답변 전달을 허용합니다.',685,249,outColor);
     }
     const key=input?'4':'8',c=blocked?red:blue;
     arrow([[324,132],[189,132]],c,false,key);
     step(key,result,'상담 앱','상담 이용자',['검사를 통과한 답변을 이용자에게 보냅니다.','상담 앱이 입력 거부 안내를 보냅니다.','상담 앱이 모델의 답변 대신 출력 거부 안내를 보냅니다.','이용자에게 민감정보를 가린 답변만 보냅니다.'][i],205,153,c);
     return finish(430);
   }
   if(id==='rseries'){
     box(247,9,508,440,'#f5f8ff','#abbfe2',14);
     head(247,9,508,'rSeries    /    F5OS-A');
     txt(268,83,'플랫폼 관리',16,accent,740,'start');
     txt(731,83,'물리 포트 · LAG · VLAN · 테넌트 배포',16,navy,590,'end');
     for(let j=0;j<2;j++){
       const y=108+169*j,on=i===j||i===2,c=on?(j?pur:blue):gray;
       const [client,req,n,vlan,vip,server]=j?['사내 직원','업무 요청','B','내부망 VLAN','사내 VIP','업무 서버']:['외부 고객','주문 요청','A','대외망 VLAN','주문 VIP','주문 서버'];
       const pool=server+' 풀';
       if(on)panels.push({title:'rSeries / F5OS-A   ·   테넌트 '+n,c,rows:[['연결망',vlan],['가상 서버',vip]]});
       box(264,y,473,153,on?white:fog,on?c:line);
       txt(280,y+31,'BIG-IP 테넌트 '+n,17,c,720,'start');
       txt(720,y+31,vlan+' 할당',15,c,600,'end');
       card(280,y+54,176,vip,'가상 서버',c,'app');
       card(544,y+54,176,pool,'멤버 선택',c);
       card(10,y+54,158,client,req,c,'user');
       card(831,y+54,159,server,'업무 처리',c);
       if(on){
         arrow([[169,y+92],[279,y+92]],c,false,n+'1');
         arrow([[457,y+92],[543,y+92]],c,false,n+'2');
         arrow([[721,y+92],[830,y+92]],c,false,n+'3');
         step(n+'1','접속',client,vip,client+'이 '+vlan+'에 연결된 테넌트 '+n+'의 '+vip+'로 접속합니다.',186,y+68,c);
         step(n+'2','풀 선택',vip,pool,'테넌트 '+n+'의 가상 서버에 연결된 '+pool+'을 선택합니다.',470,y+68,c);
         step(n+'3','전달',pool,server,'테넌트 '+n+'에서 정상 풀 멤버를 선택해 '+req+'을 전달합니다.',750,y+68,c);
       }
     }
     return finish(457);
   }
   if(id==='k8s'){
     const both=i===2;
     box(284,12,704,both?558:392,'#f6f8ff','#acbedd',13);
     txt(307,44,'Kubernetes 클러스터',19,accent,740,'start');
     card(312,70,233,'Kubernetes API','서비스와 CR 변경',pur,'file');
     card(699,70,264,'CNE Controller','변경 감지 · 설정 반영',pur,'ops');
     arrow([[545,109],[697,109]],pur,true,'A');
     arrow([[831,149],[831,196],[473,196],[473,234]],pur,true,'B');
     for(let j=0;j<(both?2:1);j++){
       const out=both?j===1:i===1,dy=166*j,suffix=both?(out?'b':'a'):'';
       const left=out?'외부 API':'클라이언트',right=out?'앱 파드':'서비스 파드';
       const from=out?right:left,to=out?left:right;
       card(11,254+dy,196,left,out?'변환 주소 수신':'외부에서 접속',blue,out?'srv':'user');
       pane(311,235+dy,310,both?'BNK   /   TMM  ·  '+(out?'외부 호출':'외부 접속'):'BNK   /   TMM',[['요청 처리',out?'출발지 주소 변환':'수신 VIP'],['전달 대상',to]]);
       card(765,254+dy,199,right,out?'외부 호출 시작':'요청 처리',teal,'app2');
       const [a,b,c,d]=out?[764,622,310,208]:[208,310,622,764];
       const x=out?639:225,z=out?225:639;
       arrow([[a,279+dy],[b,279+dy]],blue,false,'1'+suffix);
       arrow([[c,279+dy],[d,279+dy]],blue,false,'2'+suffix);
       arrow([[d,318+dy],[c,318+dy]],teal,false,'3'+suffix);
       arrow([[b,318+dy],[a,318+dy]],teal,false,'4'+suffix);
       step('1'+suffix,out?'외부 호출':'VIP',from,'TMM',out?'앱 파드가 외부 API에 새 연결을 시작합니다.':'외부 클라이언트의 요청이 서비스 VIP에 도착합니다.',x,259+dy);
       step('2'+suffix,out?'SNAT':'파드 선택','TMM',to,out?'TMM이 출발지 주소를 변환해 외부 API로 요청을 보냅니다.':'TMM이 요청을 처리할 서비스 파드를 선택합니다.',z,259+dy);
       step('3'+suffix,'응답',to,'TMM',out?'외부 API가 변환된 주소로 응답합니다.':'서비스 파드가 TMM에 응답합니다.',z,346+dy,teal);
       step('4'+suffix,'응답','TMM',from,out?'TMM이 연결 정보를 이용해 요청을 시작한 앱 파드로 응답을 보냅니다.':'TMM이 기존 연결로 클라이언트에 응답합니다.',x,346+dy,teal);
     }
     step('A','변경 알림','Kubernetes API','CNE Controller','컨트롤러가 Kubernetes API에서 서비스와 사용자 정의 리소스의 변경을 감지합니다.',568,90,pur);
     step('B','서비스 설정 전달','CNE Controller','TMM','컨트롤러가 서비스와 정책 설정을 TMM에 전달합니다.',565,176,pur);
     return finish(both?585:419);
   }
   if(id==='xc-mobile-app-shield'){
     const build=i===0,risk=i===2,c=risk?red:teal;
     panels.push({title:'Mobile App Shield',c:teal,rows:[['빌드 후','보호 처리 → 서명 → 배포'],['단말 실행',build?'설치 후 검사':risk?'위험 감지 · 앱 종료':'검사 통과 · 업무 화면']]});
     box(10,10,980,157,fog,line);
     txt(31,42,'빌드 및 배포 환경',18,navy,740,'start');
     card(30,66,219,'원본 앱','보호 전 빌드 보관',blue,'file');
     card(393,66,220,'App Shield','보호 라이브러리 적용',teal,'guard');
     card(756,66,210,'배포용 앱','서명 후 배포',blue,'app');
     arrow([[250,105],[392,105]],blue,false,'1');
     arrow([[614,105],[755,105]],blue,false,'2');
     step('1','보호 처리','원본 앱','App Shield','빌드한 앱의 원본을 보관하고 복사본에 보호 처리를 적용합니다.',268,84);
     step('2','서명·배포','App Shield','배포용 앱','보호 처리를 마친 앱에 서명하고 배포합니다.',632,84);
     box(10,222,980,162,'#f3faf6','#bfddd2');
     txt(31,256,'사용자 단말',18,teal,730,'start');
     if(build){
       txt(504,200,'단말에 설치한 뒤 앱을 실행하면 보호 코드가 동작합니다.',16,gray,570);
       card(756,281,210,'설치된 앱','사용자가 실행',gray,'app',fog);
       card(393,281,220,'실행 환경 검사','실행 시 검사 예정',gray,'guard',fog);
       card(30,281,219,'정책 적용','검사 결과에 따라 결정',gray,'file',fog);
     }else{
       arrow([[861,145],[861,280]],blue,false,'3');
       card(756,281,210,'설치된 앱','사용자가 실행',blue,'app');
       card(393,281,220,'실행 환경 검사',risk?'위험 조건 일치':'검사 통과',teal,'guard');
       arrow([[755,321],[614,321]],blue,false,'4');
       arrow([[392,321],[250,321]],c,false,'5');
       card(30,281,219,risk?'앱 종료':'업무 화면',risk?'후속 처리 중단':'인증은 별도 수행',c,risk?'stop':'app');
       step('3','설치','배포용 앱','설치된 앱','사용자가 서명된 앱을 단말에 설치합니다.',885,192);
       step('4','실행 검사','설치된 앱','실행 환경 검사','앱이 실행되면 보호 코드가 무결성과 단말 환경을 검사합니다.',631,300);
       step('5','정책 적용','실행 환경 검사',risk?'앱 종료':'업무 화면',risk?'종료 대상으로 지정한 조건이 감지되어 앱을 중단한 예입니다.':'단말 검사를 통과한 뒤 업무 화면으로 이동합니다. 로그인과 접근 권한은 별도로 확인합니다.',266,300,c);
     }
     return finish(399);
   }

   if(id==='xc-waap' && i===0){
     const re='지역 엣지(RE)',ce='고객 엣지(CE)';
     txt(123,37,'외부 사용자',17,blue,700);
     txt(427,37,'F5 글로벌 네트워크',17,teal,700);
     txt(791,37,'고객 환경',17,teal,700);
     card(10,154,173,'브라우저','공개 VIP 접속',blue,'app');
     pane(313,64,223,'지역 엣지   ·   RE',[
       ['수신','HTTPS'],['적용','WAAP 정책'],['전달','원본 풀 선택'],['응답','사용자에게 반환']
     ]);
     card(807,67,183,'공개 원본','공인 주소',teal);
     card(647,229,147,'고객 엣지','CE',teal,'guard');
     card(884,229,106,'사설 앱','내부 주소',teal,null);
     arrow([[184,174],[312,174]],blue,false,'1');
     arrow([[537,89],[806,89]],teal,false,'2a');
     arrow([[806,124],[537,124]],teal,false,'3a');
     arrow([[537,249],[646,249]],teal,false,'2b');
     arrow([[795,249],[883,249]],teal,false,'2b');
     txt(839,232,'전달',15,teal);
     arrow([[883,286],[795,286]],teal,false,'3b');
     txt(839,311,'응답',15,teal);
     arrow([[646,286],[537,286]],teal,false,'3b');
     arrow([[312,211],[184,211]],blue,false,'4');
     arrow([[721,308],[721,365],[424,365],[424,327]],pur,true,'T');
     strip(9,349,307,'a  공개 원본     /     b  사설 원본',teal);
     step('1','HTTPS','브라우저',re,'RE의 공개 VIP가 HTTPS 요청을 받고 해당 경로의 WAAP 정책을 적용합니다.',202,153);
     step('2a','공개 원본 연결',re,'공개 원본','공개 원본 풀을 선택하면 RE가 원본의 공인 주소로 직접 연결합니다.',601,68,teal);
     step('2b','터널',re,'CE 경유 사설 앱','사설 원본 풀을 선택하면 RE가 기존 터널을 통해 CE에 요청을 보내고 CE가 내부 앱에 전달합니다.',554,228,teal);
     step('3a','공개 원본 응답','공개 원본',re,'공개 원본이 요청을 처리하고 RE에 응답을 돌려줍니다.',601,145,teal);
     step('3b','복귀','사설 앱', 'CE 경유 RE','사설 앱이 CE에 응답하면 CE가 터널을 통해 RE로 전달합니다.',554,307,teal);
     step('4','응답',re,'브라우저','RE가 선택한 원본의 응답을 브라우저에 반환합니다.',202,232);
     step('T','CE가 RE에 미리 터널을 연결',ce,re,'사설 앱을 연결하려면 업무 요청이 오기 전에 CE가 RE와 보안 터널을 맺어야 합니다.',485,390,pur);
     return finish(428);
   }
   if(id==='xc-waap' && i>=2){
     const both=i===4,lb='XC HTTP LB';
     box(298,12,405,330,white,teal,12);
     head(298,12,405,'XC HTTP LB   ·   경로별 보호 정책');
     const flows=[];
     for(const j of [0,1]){
       const active=both||i===2+j,y=122+139*j,c=active?(j?teal:blue):gray;
       const app=j?'모바일 앱':'웹 브라우저',origin=j?'주문 API':'회원 서비스';
       const checks=j?[['API Security','OpenAPI 명세 검증'],['적용 대상','주문 요청의 필수 필드']]:
         [['WAF','웹 요청 검사'],['Bot Defense','자동화 판정']];
       if(active)panels.push({title:j?'POST /api/orders':'POST /login',c,rows:checks});
       card(9,y-39,172,app,j?'주문 접수':'로그인',c,j?'user':'app',active?white:fog);
       box(311,y-55,379,111,active?(j?'#ebf8f3':'#eff6ff'):fog,'none',8);
       txt(328,y-29,j?'POST  /api/orders':'POST  /login',18,c,720,'start');
       checks.forEach(([feature,value],pos)=>{
         txt(328,y+2+pos*28,feature,16,active?navy:gray,710,'start');
         txt(673,y+2+pos*28,value,16,gray,540,'end');
       });
       card(819,y-39,172,origin,j?'주문 처리':'계정 인증',c,'srv',active?white:fog);
       if(!active)continue;
       const suffix=both?(j?'b':'a'):'';
       arrow([[182,y-16],[297,y-16]],c,false,'1'+suffix);
       arrow([[704,y-16],[818,y-16]],c,false,'2'+suffix);
       arrow([[818,y+16],[704,y+16]],c,false,'3'+suffix);
       arrow([[297,y+16],[182,y+16]],c,false,'4'+suffix);
       flows.push([
         ['1'+suffix,j?'주문':'로그인',app,lb,j?'모바일 앱이 POST /api/orders로 주문을 접수합니다.':'브라우저가 POST /login으로 인증을 요청합니다.',200,y-37,c],
         ['2'+suffix,'허용 요청',lb,origin,j?'연결한 OpenAPI 명세에서 요구하는 필드를 검사하고 통과한 요청을 주문 API로 보냅니다.':'WAF와 Bot Defense가 모두 허용한 요청을 회원 서비스에 전달합니다.',722,y-37,c],
         ['3'+suffix,'원본 응답',origin,lb,j?'주문 API가 주문 처리 결과를 반환합니다.':'회원 서비스가 계정을 인증한 결과를 반환합니다.',722,y+37,c],
         ['4'+suffix,'결과 수신',lb,app,j?'모바일 앱에 주문 처리 결과를 전달합니다.':'브라우저에 로그인 결과를 전달합니다.',200,y+37,c]
       ]);
     }
     for(let n=0;n<4;n++)for(const lane of flows)step(...lane[n]);
     strip(9,373,379,'공통 운영   ·   XC 콘솔에서 경로별 정책 설정',pur);
     arrow([[387,391],[470,391],[470,343]],pur,true);
     arrow([[534,343],[534,391],[615,391]],pur,true);
     strip(615,373,376,'경로별 확인   ·   정책 판정과 원본 수신 기록 대조',pur);
     return finish(431);
   }
   if(id==='xc-api-security'){
     const block=i===1,policy=block?'Block':'Report',c=block?red:teal,lb='XC HTTP LB';
     card(12,15,227,'실제 API 호출 관측','호출된 경로와 메서드',pur,'ops');
     arrow([[240,54],[328,54]],pur,true);
     txt(284,40,'발견',15,pur);
     card(329,15,301,'API 목록과 명세 대조','담당자가 검증 대상과 필드 확인',pur,'file');
     arrow([[631,54],[718,54]],pur,true);
     txt(675,40,'설정',15,pur);
     card(719,15,270,'검증 정책','OpenAPI 연결 · 요청 검증 켜기',pur,'guard');
     arrow([[854,94],[854,122],[526,122],[526,149]],pur,true);
     txt(693,114,'HTTP LB에 적용',15,pur);
     card(12,211,173,'주문 앱','상품 번호 입력',blue,'app');
     arrow([[186,230],[310,230]],blue,false,'1');
     step('1','주문 요청','주문 앱',lb,'POST /api/orders 요청에서 정수여야 하는 sku에 문자열 "A"를 입력해 명세를 위반한 예입니다.',201,207);
     pane(311,150,378,'XC HTTP LB   ·   API Security',[
       ['요청 경로','POST  /api/orders'],['명세 조건','sku는 정수'],
       ['입력값','sku = "A"   ·   형식 불일치'],['검증 결과',policy+(block?'   ·   차단':'   ·   기록 후 전달')]
     ]);
     card(813,211,175,'주문 서버',block?'요청 미도달':'요청 수신',block?gray:teal,'srv',block?fog:white);
     if(block){
       stroke('M690 230H738',red,2,true);
       circle(748,230,11,red);
       stroke('M743 225L753 235M753 225L743 235',white,2);
       txt(751,206,'전달 중단',15,red);
     }
     if(!block){
       arrow([[690,230],[812,230]],c,false,'2');
       step('2','원본 전달',lb,'주문 서버','Report 모드에서 sku 형식 위반을 기록하고 요청을 원본에 전달합니다.',706,207,c);
       arrow([[812,269],[690,269]],c,false,'3');
       step('3','원본 응답','주문 서버',lb,'주문 서버가 자체 처리 기준에 따라 성공 또는 오류를 응답합니다.',706,293,c);
     }
     const last=block?'2':'4';
     arrow([[310,269],[186,269]],c,false,last);
     step(last,block?'차단 응답':'응답 전달',lb,'주문 앱',block?'Block 모드에서 위반을 기록하고 원본에 전달하지 않은 채 XC가 차단 응답을 보냅니다.':'주문 앱에 원본의 응답을 전달합니다. 위반 이벤트와 원본 수신 내역을 대조합니다.',201,293,c);
     arrow([[690,381],[746,381]],pur,true);
     card(747,342,241,'XC 위반 이벤트','sku 형식 위반  ·  '+policy,pur,'file');
     strip(12,354,272,'관측과 명세 검증은 별도 설정',pur);
     return finish(442);
   }
   throw Error("Missing detailed architecture for "+id+" / "+mode);
 }
 // Static outbound SSLO views. Diagram keys and the accessible list share one source.
 function orchestrator(p,i,compact){
   // F5 and Fortinet marks via Simple Icons (simpleicons.org).
   const modes=p.brochure.modes, mode=modes[i],purple='#64509e';
   const rows=[
    [['TLS 접속','사내 단말 → SSLO','사용자가 외부 웹에 접속하면 SSLO가 목적지와 보안 정책을 확인합니다.',blue],
     ['복호화','Client SSL → 검사 구간','검사 대상으로 분류된 연결을 종료하고 HTTP 내용을 검사 체인으로 보냅니다.',green],
     ['보안 검사','서비스 체인 → SSLO','인라인 장비가 허용한 요청을 SSLO가 돌려받습니다. 장비별 순서는 다음 탭에서 확인하세요.',green],
     ['재암호화','SSLO → 외부 웹','별도의 서버 측 TLS 연결로 요청을 전달합니다. 응답은 반대 방향으로 돌아옵니다.',blue]],
    [['IPS 전달','SSLO → IPS','SSLO가 복호화한 요청을 첫 번째 인라인 서비스로 보냅니다.',green],
     ['IPS 복귀','IPS → SSLO','침입 방지 정책이 허용한 요청만 SSLO로 돌아옵니다. 차단 시 다음 단계로 가지 않습니다.',green],
     ['DLP 전달','SSLO → DLP','SSLO가 두 번째 서비스에 요청을 전달합니다. DLP는 파일이나 본문의 유출 정책을 검사합니다.',green],
     ['DLP 복귀','DLP → SSLO','허용된 요청이 SSLO로 돌아오면 외부 서버에 재암호화해 보냅니다.',green]],
    [['사용자 측','VLAN 10 → BIG-IP','단말 트래픽이 VLAN 10으로 들어옵니다. 아래 번호는 설계 예시입니다.',blue],
     ['멤버 A 경로','VLAN 100 → 101','A를 선택하면 스위치가 VLAN 100을 A의 입력 포트에 연결합니다. 출력 포트는 VLAN 101로 복귀합니다.',green],
     ['멤버 B 경로','VLAN 200 → 201','B를 선택한 연결은 별도 VLAN 쌍을 사용합니다. 두 경로는 대안이며 순서대로 통과하지 않습니다.',purple],
     ['외부 측','BIG-IP → VLAN 20','선택한 멤버에서 돌아온 요청을 다시 암호화해 외부로 전송합니다. 스위치의 태그와 액세스 포트 매핑을 대조합니다.',blue]],
    [['사이트 접속','단말 → SSLO','단말이 TLS 연결을 시작합니다. 이 예시에서는 ClientHello의 SNI로 목적지 호스트를 확인합니다.',blue],
     ['원본 연결','SSLO → 웹 서버','SSLO가 외부 서버에 별도 TLS 연결을 시작합니다.',blue],
     ['원본 인증서','웹 서버 → SSLO','서버가 원본 인증서를 보냅니다. 서버 측 검증 정책에 따라 인증서 체인과 이름을 확인합니다.',purple],
     ['사이트 인증서','SSLO → 단말','SSLO가 사내 CA로 서명한 사이트 인증서를 제시합니다. 단말이 이 CA를 신뢰해야 합니다.',red]],
    [['정책 조회','사내 단말 → SSLO','도메인과 분류 정보를 승인된 예외 목록과 대조합니다. Microsoft 365 전체를 일괄 제외하지 않습니다.',blue],
     ['일반 웹','검사 정책 → 서비스 체인','일반 웹 요청은 복호화 후 IPS와 DLP를 거쳐 재암호화합니다.',green],
     ['승인된 예외','예외 정책 → 원본 서버','이 예에서는 지정된 목적지에만 TLS Bypass와 서비스 체인 미지정을 함께 적용합니다.',purple],
     ['결과 대조','단말 인증서 · 정책 로그','원본 발급자가 유지되는지 확인하고 정책 일치 기록 및 체인 통계와 대조합니다.',blue]],
    [['일부 장애','서비스 풀 → 정상 멤버','모니터가 A의 장애를 감지했습니다. B가 가용하면 새 연결은 B를 사용합니다. 기존 연결 유지 여부는 따로 검증합니다.',green],
     ['Ignore','전체 장애 → 다음 단계','이 서비스만 건너뛰고 다음 단계로 진행합니다. 누락된 검사에 대한 위험 수용과 경보가 필요합니다.',purple],
     ['Reset','전체 장애 → 연결 종료','TCP 연결을 리셋합니다. 클라이언트가 연결 종료를 즉시 인지할 수 있습니다.',red],
     ['Drop','전체 장애 → 패킷 폐기','패킷을 응답 없이 버립니다. 클라이언트에서는 재전송이나 시간 초과로 보일 수 있습니다.',red]]
   ][i];
   const steps=rows.map(([title,route,text,c],n)=>({key:String(n+1),title,route,text,c}));
   const tint=c=>c===red?'#fff3f5':c===green?'#eaf8f3':c===purple?'#f5f2fd':'#f1f7fd';
   const txt=(x,y,t,w,c=ink,n=17,a='middle')=>fit(x,y,t,n,c,680,w,a);
   const icon=(x,y,k,c)=>k==='ft'||k==='f5'?group(x-15,y-15,1.25,path(k==='ft'?'M0 9.785h6.788v4.454H0zm8.666-6.33h6.668v4.453H8.666zm0 12.637h6.668v4.454H8.666zm8.522-6.307H24v4.454h-6.812zM2.792 3.455C1.372 3.814.265 5.404 0 7.425v.506h6.788V3.454zM0 16.091v.554c.24 1.926 1.276 3.466 2.624 3.9h4.188v-4.454zm24-8.184v-.506c-.265-1.998-1.372-3.587-2.792-3.972h-4.02v4.454H24zM21.376 20.57c1.324-.458 2.36-1.974 2.624-3.9v-.554h-6.812v4.454Z':'M12 0C5.373 0 0 5.373 0 12a11.943 11.943 0 002.336 7.1113c.509.004.8594-.111.8984-.33.046-.229.0068-.5825-.0332-.9395a55.067 55.067 0 01-.2344-7.4473c-.609.027-1.1547.055-1.6777.086.02-.471.046-.9188.084-1.3828.517-.05 1.064-.0936 1.666-.1446.026-.406.0568-.7983.0918-1.1953.27-2.43 2.828-3.9162 4.959-4.4902.946-.23 1.5245-.3022 1.9785-.3262.164-.005.3405-.0117.5175-.0117.442 0 .8899.0414 1.1739.2344.46.345.9135.6873 1.3965 1.0683.048.065.1024.1678-.0176.3438-.222.26-.4371.5084-.6621.7754-.13.157-.3454.1164-.5274.0664-.38-.194-.7462-.3728-1.1172-.5528-.672-.299-1.3666-.6061-2.1406-.5761-.483.039-.951.532-1 1.209a101.41 101.41 0 00-.1504 3.2285c1.343-.038 2.6837-.0624 4.0957-.0684l-.002.9453c-.46.206-.8954.413-1.3574.623-.953.011-1.8595.0202-2.7715.0352a125.13 125.13 0 00.1192 7.9317c.024.378.0424.7605.1504 1.0175.13.322.8798.5701 2.5098.6621.007.284.0153.5532.0253.8282-2.655-.077-5.205-.3302-7.248-.6992A11.962 11.962 0 0012 24c6.628 0 12-5.373 12-12a11.942 11.942 0 00-2.0957-6.7754c-.147.607-.2252 1.2378-.3672 1.8828-1.8-.234-3.9131-.4053-6.2871-.4883-.191.602-.3711 1.192-.5781 1.836 3.973.245 5.9048 1.2924 7.0508 2.5254 1.113 1.248 1.3501 2.6262 1.2851 3.9062-.143 2.081-1.0613 3.3971-2.3203 4.3711-1.274.96-2.8139 1.436-4.0469 1.539-1.819.137-4.2515-.2962-4.7695-.6132a178.03 178.03 0 01-.9492-2.2012c-.08-.166-.1294-.3371.0976-.5351.354-.339.6928-.6667 1.0508-1.0137.158-.155.3338-.2991.4668-.0781.489.755.9473 1.4477 1.4063 2.1367.522.77 1.3167 1.4695 3.0527 1.3535 1.459-.13 2.5675-1.2333 2.6855-2.4473.128-2.246-2.1446-3.8396-8.0546-4.3496a2571.27 2571.27 0 013.123-9.371c1.404.065 2.7043.1798 3.9453.3398.919.116 1.772.3287 2.627.4277A11.973 11.973 0 0012 0zm10.0195 21.1113c-.5006 0-.9082.4076-.9082.9082 0 .5007.4076.9082.9082.9082.5007 0 .9082-.4075.9082-.9082 0-.5006-.4075-.9082-.9082-.9082zm0 .127c.4318 0 .7793.3495.7793.7812a.7776.7776 0 01-.7793.7793c-.4317 0-.7812-.3475-.7812-.7793a.7809.7809 0 01.7812-.7812zm-.3652.2773v.9961h.1738v-.3926h.1387c.092 0 .1583.0112.1953.0332.062.037.0938.1146.0938.2286v.08l.002.0293a.07.07 0 01.0039.0118c0 .005-.0001.0068.0039.0098h.162l-.0058-.0137a.106.106 0 01-.0078-.0488.6846.6846 0 01-.004-.0743v-.0742a.276.276 0 00-.0527-.1543c-.037-.053-.0948-.0846-.1718-.0976A.408.408 0 0022.328 22c.066-.042.0977-.1103.0977-.1973 0-.124-.0503-.21-.1543-.252a.752.752 0 00-.2695-.035zm.1738.123h.1504a.45.45 0 01.211.0372c.042.024.0664.0735.0664.1445a.153.153 0 01-.1036.1563.451.451 0 01-.166.0214h-.1582z',red)):glyph(x,y,k,30,c);
   const card=(x,y,w,k,t,u,c=blue)=>rect(x,y,w,78,tint(c),c,10)+icon(x+28,y+39,k,c)+txt(x+53,y+33,t,w-62,c,18,'start')+txt(x+53,y+57,u,w-62,gray,15,'start');
   const bar=(x,y,w,t,u,c=red)=>rect(x,y,w,78,white,c,10)+block(x,y,w,36,c,9)+block(x,y+22,w,14,c,0)+txt(x+w/2,y+25,t,w-18,white,19)+txt(x+w/2,y+62,u,w-14,c,16);
   const tag=(x,y,t,w,c=gray)=>rect(x-w/2,y-16,w,32,tint(c), 'none',6)+txt(x,y+6,t,w-10,c,16);
   const flow=(n,x,y,part='',title='',size=16)=>{
     const c=rows[n-1][3];
     return '<g data-flow="'+n+'">'+part+'<g data-marker="'+n+'">'+dot(x,y,11,c)+label(x,y+5,n,14,white,750)+'</g>'+(title?txt(x+17,y+6,title,230,c,size,'start'):'')+'</g>';
   };
   const arrow=(x,y,X,Y,c=blue)=>{
     const a=Math.sign(X-x),b=Math.sign(Y-y);
     return '<polyline points="'+x+','+y+' '+X+','+Y+'" fill="none" stroke="'+c+'" stroke-width="2.3"/>'+path('M'+X+' '+Y+'l'+(-10*a+5*b)+' '+(-10*b-5*a)+'l'+(-10*b)+' '+(10*a)+'Z',c);
   };
   const rule=(x,y,X,Y)=>'<path d="M'+x+' '+y+'L'+X+' '+Y+'" stroke="#bccbda" stroke-width="1.6" stroke-dasharray="5 5"/>';
   const lock=(x,y,open=false)=>group(x-10,y-10,1,block(2,9,16,12,open?green:blue,3)+path(open?'M6 10V6a5 5 0 0 1 10 0':'M5 10V6a5 5 0 0 1 10 0V10','none',open?green:blue,2.4)+dot(10,15,1.8,white));
   const user=(y)=>card(14,y,184,'laptop','사내 단말','Client',blue);
   const web=(y)=>card(802,y,184,'firewall','경계 방화벽','외부 웹 서버로',blue);
   let s='';
   if(i===0){
     s=user(85)+web(85)+bar(337,42,326,'BIG-IP SSL Orchestrator','정책 판단   ·   TLS 종단   ·   재암호화')+
       rect(337,126,326,60,white,red,9)+icon(375,159,'f5')+txt(516,165,'Client SSL   |   Server SSL',238,red,18)+
       flow(1,218,99,arrow(198,124,337,124),'TLS 요청')+lock(311,98)+flow(4,682,99,arrow(663,124,802,124),'TLS 전달')+lock(776,98)+
       txt(267,151,'Client side',130,gray,15)+txt(732,151,'Server side',130,gray,15)+
       rect(126,260,748,149,'#f5fbf9','#94c6b4',12)+lock(367,286,true)+txt(514,292,'서비스 체인  ·  평문 검사 구간',270,green,18)+
       flow(2,302,222,arrow(421,186,421,260,green),'검사 전달')+flow(3,610,222,arrow(579,260,579,186,green),'검사 복귀')+
       card(152,311,210,'firewall','NGFW','방화벽 정책',green)+card(395,311,210,'inspect','IPS','침입 방지',green)+card(638,311,210,'approved','DLP','정보 유출 방지',green)+
       tag(500,20,'L3 Outbound  ·  Transparent',278,gray);
   }else if(i===1){
     s=tag(500,28,'검사 순서    1. IPS    →    2. DLP',344,green)+
       card(16,171,226,'inspect','인라인 IPS','1차 · 침입 방지',green)+card(758,171,226,'approved','인라인 DLP','2차 · 유출 방지',green)+
       bar(370,117,260,'BIG-IP SSLO','복호화된 업로드 요청')+
       rect(370,204,260,105,white,red,10)+txt(500,235,'IPS 복귀 후 DLP로 전달',238,red)+rule(388,253,612,253)+txt(500,284,'최종 허용 후 재암호화',230,ink)+
       flow(1,264,153,arrow(370,182,242,182,green),'전달')+flow(2,264,264,arrow(242,232,370,232,green),'복귀')+
       flow(3,654,153,arrow(630,182,758,182,green),'전달')+flow(4,654,264,arrow(758,232,630,232,green),'복귀')+
       tag(500,378,'인라인 장비에서 차단한 요청은 다음 검사 단계로 전달되지 않습니다.',683,gray);
   }else if(i===2){
     s=rect(32,196,936,114,'#f2f6fa','#a4b6c8',12)+
       txt(500,225,'SW-01',140,ink,19)+txt(500,247,'L2 스위치',140,gray,15)+
       rule(51,260,949,260)+txt(500,291,'Gi1/0/1   ·   802.1Q Trunk',310,ink,18)+
       txt(200,291,'Tagged   100 / 101',280,green)+txt(800,291,'Tagged   200 / 201',280,purple)+
       tag(500,45,'L2 Inline',155,gray)+txt(500,89,'Ratio  1 : 1',155,ink,18)+txt(500,118,'세션별 1대 선택',158,gray,16)+
       user(404)+web(404)+bar(331,404,338,'BIG-IP SSL Orchestrator','1.1   ·   Client      |      1.2   ·   Egress')+
       flow(1,214,417,arrow(198,443,331,443),'VLAN 10')+flow(4,685,417,arrow(669,443,802,443),'VLAN 20')+
       txt(264,468,'Untagged',120,gray,15)+txt(736,468,'Untagged',120,gray,15)+
       arrow(500,403,500,310,blue)+arrow(518,310,518,403,blue)+
       txt(382,350,'1.3  ·  Tagged',186,blue,18)+txt(382,374,'검사망 전용 링크',186,gray,15)+
       txt(650,350,'100 · 200   송신',200,blue)+txt(650,375,'101 · 201   복귀',200,blue);
     for(const [x,n,v,c] of [[229,2,100,green],[771,3,200,purple]]){
       const a=n===2, left=x-91,right=x+91;
       s+=rect(x-181,12,362,85,white,c,10)+icon(x-110,36,'ft')+txt(x+8,43,'FortiGate '+(a?'A':'B'),181,c,20)+
       rule(x-163,59,x+163,59)+txt(left,84,'port3  ·  IN',140,ink)+txt(right,84,'port4  ·  OUT',140,ink)+
       flow(n,x-157,36,arrow(left,196,left,97,c)+arrow(right,97,right,196,c)+
         tag(left,149,'Access  '+v,132,c)+tag(right,149,'Access  '+(v+1),132,c)+
         txt(left,225,a?'Gi1/0/11':'Gi1/0/13',152,c,18)+txt(right,225,a?'Gi1/0/12':'Gi1/0/14',152,c,18)+
         txt(left,247,'From BIGIP',164,gray,15)+txt(right,247,'To BIGIP',164,gray,15));
     }
   }else if(i===3){
     s=card(17,12,224,'laptop','사내 단말','사내 CA 신뢰')+card(381,12,238,'f5','BIG-IP SSLO','Forward Proxy',red)+card(759,12,224,'monitor','웹 서버','원본 인증서');
     for(const x of [129,500,871])s+=rule(x,90,x,353);
     [[129,500,142,'ClientHello · SNI'],[500,871,204,'서버 측 ClientHello'],[871,500,266,'원본 인증서 · 신뢰 검증'],[500,129,328,'사내 CA 서명 인증서']].forEach(([x,X,y,t],j)=>{s+=flow(j+1,Math.min(x,X)+75,y-21,arrow(x,y,X,y,rows[j][3]),t)});
     s+=tag(311,383,'Client-side TLS',315,blue)+tag(688,383,'Server-side TLS',315,blue);
   }else if(i===4){
     s=card(16,166,176,'laptop','사용자','HTTPS')+bar(311,166,198,'SSLO','목적지 정책 평가')+
       flow(1,212,182,arrow(192,205,311,205),'SNI')+rule(509,205,563,205)+rule(563,90,563,298)+
       flow(2,585,67,arrow(563,90,695,90,green),'일반 웹')+card(695,51,284,'inspect','Intercept · 검사','IPS → DLP → 재암호화',green)+
       flow(3,585,274,arrow(563,298,695,298,purple),'승인 목록')+card(695,259,284,'approved','Bypass · 예외','Microsoft 365 일부',purple)+
       tag(836,161,'체인 사용  ·  사내 CA',266,green)+tag(836,367,'체인 없음  ·  원본 인증서',266,purple)+
       flow(4,84,347,rect(51,319,426,57,'#f1f7fd','none',10),'정책 로그와 인증서 발급자 대조',16);
   }else{
     s=txt(224,38,'멤버 1대 장애',400,ink,21)+txt(725,38,'서비스 전체 장애',465,ink,21)+rule(451,22,451,398)+
       tag(222,86,'A  ·  DOWN     /     B  ·  UP',355,green)+tag(725,86,'A  ·  DOWN     /     B  ·  DOWN',388,red)+
       card(100,128,248,'f5','SSLO','신규 연결 분산',red)+
       flow(1,250,246,arrow(224,206,224,290,green),'정상 멤버 선택')+card(100,290,248,'ft','FortiGate B','검사 계속',green)+
       txt(726,136,'Service Down Action  ·  셋 중 하나 적용',475,gray,16);
     ['Ignore','Reset','Drop'].forEach((t,j)=>{const y=184+j*82,c=rows[j+1][3];s+=flow(j+2,508,y,rect(480,y-31,502,62,tint(c),'none',9)+txt(727,y+6,['해당 검사 생략 후 진행','TCP 연결 리셋','응답 없이 폐기'][j],219,c,17,'start'),t,18)});
   }
   const svg=(k,w,h,v)=>'<svg class="sslo-static map-'+k+'" role="img" aria-label="'+esc(mode[0]+' · '+mode[1])+'" viewBox="0 0 '+w+' '+h+'" xmlns="http://www.w3.org/2000/svg">'+v+'</svg>';
   const wide=svg('wide',1000,i===2?502:425,s);
   const mini=[
     ['laptop','f5','inspect','monitor'],['inspect','f5','approved','f5'],[],['laptop','f5','monitor','approved'],['laptop','inspect','approved','monitor'],['ft','chain','deny','firewall']
   ][i];
   const small=i===2?svg('small',360,544,
     [green,purple].map((c,j)=>{
       const x=92+j*176,v=100+j*100;
       return rect(x-84,12,168,89,white,c,8)+icon(x-55,40,'ft')+txt(x+16,46,'FortiGate '+(j?'B':'A'),116,c,16)+
         txt(x-42,86,'port3',72,ink,15)+txt(x+42,86,'port4',72,ink,15)+
         flow(2+j,x,136,arrow(x-42,185,x-42,101,c)+arrow(x+42,101,x+42,185,c)+
          tag(x-42,136,String(v),45,c)+tag(x+42,136,String(v+1),45,c)+
          txt(x-42,207,'Gi1/0/'+(11+j*2),80,c,15)+txt(x+42,207,'Gi1/0/'+(12+j*2),80,c,15));
     }).join('')+
     rect(8,221,344,89,'#f0f4fa','#8ea2b7',9)+txt(180,247,'SW-01   ·   Gi1/0/11–14   Access',320)+
     txt(180,273,'Gi1/0/1   ·   802.1Q Trunk',320,blue,16)+txt(180,295,'100  /  101  /  200  /  201',300,gray,15)+
     arrow(165,379,165,310,blue)+arrow(195,310,195,379,blue)+txt(81,352,'1.3 · 송신',130,blue,15)+txt(273,352,'1.3 · 복귀',130,blue,15)+
     bar(37,379,286,'BIG-IP SSLO','1.1   ·   Client     |     1.2   ·   Egress')+
     flow(1,36,519,arrow(106,492,106,457),'VLAN 10')+flow(4,209,519,arrow(254,457,254,492),'VLAN 20')
   ):svg('small',360,384,steps.map(({title,route,c},j)=>{
     const y=12+92*j;
     return flow(j+1,34,y+24,rect(9,y,342,72,tint(c),c,9)+icon(317,y+36,mini[j],c)+txt(51,y+55,route,245,gray,14,'start')+
       (j<3&&[0,1,3].includes(i)?arrow(180,y+72,180,y+92,c):''),title);
   }).join(''));
   return compact==='scene'?{html:wide+small,steps}:compact?small:wide+small;
 }
 function draw(p,i,compact=false){
   if(p.id==='sslo')return orchestrator(p,i,compact);
   // WAAP's before/after tab compares operations and stays in the portfolio layout.
   if(detailedIds.has(p.id)&&!(p.id==='xc-waap'&&i===1))return detail(p,i,compact);
   const d=p.brochure,id=p.id,mode=d.modes[i],cfg=mode[2];
   const tone=({adsp:green,pqc:green})[id]||palette[p.category];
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
       'platform-migrate':'UCS 이관','API Security Local Edition':'Local Edition','Client-Side Defense':'XC CSD','BIG-IP Next for K8s':'BIG-IP Next K8s','NGINX One Console':'NGINX One 관리',
       'Zero Trust Access':'접근 제어','Web App Scanning':'XC WAS','Secure Web Gateway':'SWG',
       'NGINX Gateway Fabric':'Gateway Fabric','NVIDIA BlueField-3':'BlueField-3','Mobile App Shield':'App Shield',
       'AI Security Platform':'AI 보안 플랫폼','Ingress Controller':'NGINX Ingress',
       'Connection Server':'연결 서버','BIG-IP Advanced WAF':'BIG-IP AWAF','BIG-IP A  ·  Active':'A · Active','BIG-IP B  ·  Active':'B · Active','BIG-IP B  ·  Standby':'B · Standby','BIG-IP LTM + WAF':'LTM + WAF',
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
     const [raw,...caption]=t.split(' ');
     links.push({a,b,raw,title:caption.join(' '),c,dash,points,xy});
   }
   // Separate the two directions and align each caption with its own line.
   function spreadFork(a,b,offset){return (a==='d0'&&offset>0)||(b==='d1'&&offset<0)}
   function line(a,b,t,c=blue,offset=0,dash=false){
     const A=nodes[a],B=nodes[b],reverse=B.x<A.x,L=reverse?B:A,R=reverse?A:B;
     const angle=Math.atan2(R.y-L.y,R.x-L.x),co=Math.cos(angle),si=Math.sin(angle);
     const x1=L.x+L.rx+4,x2=R.x-R.rx-4;
     const forkStart=L.id==='mid'&&R.x===859;
     const y1=forkStart?L.y+(R.id==='d0'?-15:15)+offset*.68:L.y+(x1-L.x)*Math.tan(angle)+offset;
     const fanEnd=R.id==='mid'&&(L.id==='u0'||L.id==='u1');
     const y2=fanEnd?R.y+(L.id==='u0'?-17:17)+offset*.61:R.y-(R.x-x2)*Math.tan(angle)+offset;
     const dy=offset>0?17:-17;
     const slide=forkStart&&spreadFork(a,b,offset)?58:(a==='u1'&&offset<0||b==='u0'&&offset>0)?-44:0;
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

   // Workload examples run through the same edge numbering and mobile renderer.
   // Scenario data supplies the actual endpoints and captions. Every path
   // goes through the same wire list used by the detail, zoom and print views.
   function adoption(){
     const [kind,dev,captions]=p.plans[i];
     const step=n=>n+' '+captions[n-1];
     function node(key,j,x,y,color){
       const k=dev[j][0];
       put(key,x,y,dev[j],k.startsWith('@NGINX')?green:k[0]==='@'?red:color);
     }
     if(kind==='merge'||kind==='double'||kind==='split'){
       const fork=kind==='split';
       height=373;
       const side=fork?859:132;
       const top=fork?'d0':'u0',bottom=fork?'d1':'u1';
       area(fork?725:15,28,fork?258:240,330,mode[0],fork?green:blue);
       node(top,fork?2:0,side,100,blue);
       node(bottom,fork?3:1,side,263,dev[fork?3:1][3]==='bad'?red:green);
       node('mid',fork?1:2,fork?424:561,181,control);
       node('leaf',fork?0:3,fork?108:882,181,fork?blue:green);
       if(fork){
         line('leaf','mid',step(1),blue);
         line('mid',top,step(2),green);
         line('mid',bottom,step(3),dev[3][3]==='bad'?red:control);
       }else{
         line(top,'mid',step(1),dev[0][3]==='bad'?red:blue);
         line(bottom,'mid',step(2),control);
         if(kind==='double')pair('leaf','mid',step(3),step(4),green);
         else line('mid','leaf',step(3),green);
       }
     }else if(kind==='parallel'){
       height=342;
       for(let j=0;j<2;j++){
         const y=83+164*j,col=j?green:blue;
         zones+=rect(24,y-61,952,148,white,j?'#b8d9cd':'#c3d6e9',8,1.2);
         node('a'+j,2*j,186,y,col);
         node('b'+j,2*j+1,812,y,col);
         line('a'+j,'b'+j,step(j+1),dev[2*j][3]==='bad'?red:col);
       }
     }else if(kind==='pipe'||kind==='cycle'){
       height=234;
       const xs=[102,367,633,898],cols=[blue,control,green,green];
       xs.forEach((x,j)=>node('x'+j,j,x,114,cols[j]));
       for(let j=0;j<3;j++){
         const l='x'+j,r='x'+(j+1);
         if(j===2&&kind==='cycle')pair(l,r,step(3),step(4),green);
         else line(l,r,step(j+1),cols[j]);
       }
     }else{
       const side=dev.length===4,dual=kind==='loop';
       height=side?393:231;
       const y=side?86:104;
       node('src',0,120,y,blue);node('mid',1,500,y,control);node('dst',2,880,y,green);
       if(side){
         area(292,245,416,134,kind==='skip'?'예외 경로':dual?'복호화 구간':kind==='policy'?'정책 기준':kind==='observe'?'브라우저 관측':'별도 점검',control,392);
         node('aux',3,500,292,control);
         if(kind!=='skip'){
           const vertical=(num,x,up,tx,c)=>{
             const pts=[[x,y+(dev[1][2]?84:65)],[x,253]];
             wire(up?'aux':'mid',up?'mid':'aux',step(num),c,up?pts.reverse():pts,[tx,201,204],!dual);
           };
           if(dual){vertical(2,479,false,362,control);vertical(3,521,true,638,control)}
           else vertical(kind==='policy'?1:kind==='feed'?3:2,500,kind==='policy',625,control);
         }
       }
       if(kind==='round'){
         pair('src','mid',step(1),step(4),blue);
         pair('mid','dst',step(2),step(3),green);
       }else if(kind==='return'||kind==='exchange'){
         line('src','mid',step(1),blue,-16);
         line('mid','src',step(2),dev[1][3]==='bad'?red:green,16);
         if(kind==='exchange')wire('src','dst',step(3),control,[[120,66],[120,37],[880,37],[880,66]],[500,16,323],true);
       }else{
         line('src','mid',step(kind==='policy'?2:1),blue);
         line('mid','dst',step(dual?4:kind==='policy'||kind==='observe'?3:2),green);
       }
     }
     if(links.length!==captions.length)throw Error('Case plan mismatch '+p.slug);
   }

   function objectStorage(){
     if(second){
       height=425;
       area(18,29,964,364,'외부 모니터  ·  풀 멤버별로 실행',control);
       put('probe',142,151,['@LTM','BIG-IP LTM','EAV 모니터'],blue);
       put('test',859,151,['bucket','점검 전용 버킷','노드별 임시 객체'],green);
       const calls=['1 PUT  ·  임시 객체 생성','2 GET  ·  같은 객체 읽기','3 DELETE  ·  점검 객체 삭제'];
       calls.forEach((t,n)=>{
         const y=94+n*61;
         wire('probe','test',t,control,[[209,151+(n-1)*21],[275,y],[756,y],[808,151+(n-1)*21]],[505,y-16,285],true);
       });
       put('result',142,310,['screen','풀 멤버 상태','정상 예시'],green);
       wire('probe','result','4 상태 반영',green,[[142,230],[142,277]],[229,254,138],true);
       zones+=block(332,271,566,1,'#c7d4e2');
       note(615,309,'세 작업의 응답 코드와 시간 제한을 확인',ink,550);
       note(615,340,'업무 객체와 분리된 점검용 키만 사용',gray,532);
       return;
     }
     height=425;
     area(17,27,443,369,'클라이언트  ·  HTTPS',blue);
     area(489,27,493,369,'S3 호환 스토리지  ·  API 풀',rear);
     put('client',102,176,['srv','백업 서버',third?'객체 다운로드':'객체 업로드'],blue);
     put('vip',474,176,['@LTM','BIG-IP LTM','s3.example.com'],rear);
     zones+=block(451,128,46,131,white);
     put('a',862,98,['bucket','API 노드 A',third?'쓰기 점검 실패':'정상  ·  선택',third?'bad':''],green);
     put('b',862,285,['bucket','API 노드 B',third?'정상  ·  선택':'정상'],green);
     pair('client','vip',third?'1 GET 요청':'1 PUT 요청',third?'4 파일 수신':'4 업로드 완료');
     pair('vip',third?'b':'a',third?'2 B로 조회':'2 A로 전송',third?'3 객체 반환':'3 저장 성공',rear);
     if(third)line('vip','a','H 점검 실패',red,0,true);
     note(228,315,third?'노드 A 제외 후 새 연결':'BIG-IP 21.0 프로파일 예시',blue,387);
     note(228,343,third?'접속 주소는 그대로 유지':'s3-tcp  /  s3-default-clientssl',ink,385);
   }
   function horizon(){
     if(third){
       height=449;
       area(15,29,615,176,'서비스 주소 조회',blue);
       area(657,29,326,176,'주 센터',red);
       area(328,247,655,183,'복구 센터  ·  새로 접속',green);
       put('user',115,103,['pc','Horizon Client','재귀 DNS 이용'],blue);
       put('gslb',503,103,['@DNS','BIG-IP DNS','단일 도메인'],blue);
       put('main',827,103,['@LTM','주 센터 VIP','응답 후보에서 제외','bad'],red);
       put('dr',503,333,['@LTM','복구 센터 VIP','신규 연결'],green);
       put('uag',842,333,['uag','복구 센터 UAG','VDI 접속'],green);
       pair('user','gslb','1 주소 질의','2 복구 센터 IP');
       line('gslb','main','H 서비스 장애',red,0,true);
       wire('user','dr','3 새 HTTPS 연결',blue,[[115,185],[115,333],[437,333]],[274,313,218]);
       line('dr','uag','4 정상 UAG 선택',green);
       return;
     }
     height=435;
     area(180,28,519,389,'DMZ  ·  UAG 부하 분산',rear);
     area(719,28,264,389,'내부 업무망',blue);
     const active=second?'02':'01',other=second?'01':'02';
     put('user',84,148,['pc','Horizon Client','외부 사용자'],blue);
     put('front',319,148,['@LTM','BIG-IP LTM','외부 VIP'],rear);
     put('gateway',594,148,['uag','UAG '+active,'선택한 게이트웨이'],green);
     put('other',594,321,['uag','UAG '+other,second?'점검 실패':'다른 접속 가능',second?'bad':'off'],blue);
     put('broker',859,91,['srv','Connection Server','권한 확인 · 할당'],blue);
     put('desktop',859,321,['desktop','Horizon Agent','가상 데스크톱'],green);
     // XML-API and Blast are separate connections that share an ingress appliance.
     line('user','front','1 로그인',blue,-23);
     line('front','gateway','2 UAG '+active,blue,-23);
     wire('gateway','broker','3 할당 요청',blue,[[639,123],[691,91],[818,91]],[744,74,139]);
     line('user','front','4 Blast',green,23);
     line('front','gateway','5 동일 UAG',green,23);
     wire('gateway','desktop','6 화면 연결',green,[[639,170],[682,193],[682,321],[813,321]],[750,303,136]);
     if(second)wire('front','other','H 장애 감지',red,[[374,172],[538,301]],[504,246,137,38],true);
     note(320,324,second?'UAG 02로 새 접속':'인증 연결  ·  XML-API',blue,248);
     note(320,352,second?'두 연결 모두 02로 전달':'화면 연결  ·  Blast',green,252);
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
       wire('pub','re','3a 원본 응답',rear,[[796,107],[457,183]],[694,147,168,-13]);
     }
     if(privatePath){
       wire('re','ce','2b 터널 경유',rear,[[458,199],[618,295]],[563,241,157,31]);
       line('ce','priv','3b 내부 전달',rear);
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
     afm:['@AFM','BIG-IP AFM','관리 포트 연결','관리 서비스','허용 규칙','거부 규칙','방화벽 로그','접속 대역'],
     swg:['@SWG','SSLO + SWG','외부 웹 접속','외부 사이트','허용 범주','제한 범주','URL 분류','접근 정책'],
     'xc-waf':['~WAF','XC HTTP LB','규칙 위반 요청','웹 서버','Monitoring','Blocking','보안 이벤트','위반 규칙'],
     'xc-bot-defense':['~BOT','XC Bot Defense','로그인 요청','회원 서비스','Flag','Block','봇 분석','자동화 판정'],
     'nginx-waf':['@NGINX','F5 WAF for NGINX','위반 요청','API 서버','탐지 모드','차단 모드','보안 로그','정책 위반'],
     'nginx-dos':['@NGINX','F5 DoS for NGINX','요청량 급증','업무 서버','정상 패턴','완화 적용','동작 분석','서버 상태'],
     'workforce-ai':['~AI','Workforce AI','직원 질문','외부 AI','이용 허용','접근 제한','그룹 정책','민감 정보']
   };
   function policy(){
     const [k,name,q,target,ok,ko,log,field]=policies[id],limit=id==='nginx-dos',deny=second&&!limit;
     const status=third?'민감 정보 가림':second?ko:ok;
     const inbound=id==='afm'?N[0][1]:id==='workforce-ai'?'직원 단말':'클라이언트';
     const logName=limit?'정상 범위 대조':id==='swg'?'범주별 접근 결정':id==='workforce-ai'?'조직 정책 대조':'이벤트 기록';
     const perimeter=id==='afm'||id==='swg'||id==='workforce-ai';
     const bot=id==='xc-bot-defense';
     const audit=id==='nginx-waf'||id==='xc-waf';
     if(perimeter){
       height=430;
       area(18,29,362,383,id==='afm'?'접속 대역':'사내 네트워크',blue);
       area(397,29,206,383,id==='afm'?'방화벽 경계':'접근 정책',rear);
       area(620,29,362,383,id==='afm'?'보호 대상':'외부 서비스',rear);
     }else if(bot){
       height=462;
       area(249,26,504,406,'Bot Defense Standard',rear);
       zones+=block(271,222,457,1,'#c8dfcf');
     }else if(audit||limit){
       height=410;
       area(14,28,972,174,limit?'서비스 트래픽과 서버 상태':name,blue);
     }else planes('서비스 구간  ·  '+name,'보안 운영  ·  '+log);
     traffic(['pc',inbound,id==='xc-bot-defense'?'행동 신호 수집':q],
       [k,name,status,deny?'bad':''],['srv',target,deny?'요청 미전달':third?'가린 질문 수신':'요청 처리',deny?'off':''],
       '1 '+q,third?'2 수정한 질문':limit&&second?'2 정상 요청만 전달':'2 요청 전달','3 응답',
       deny?(id==='afm'?'2 연결 거부 예시':'2 차단 응답'):'4 응답 전달',{cut:deny});
     put('hub',500,335,[limit?'screen':'file',log,field],control);
     put('op',110,335,['admin','운영 담당자','정책 설정'],blue);
     put('review',887,335,['screen',limit?'완화 현황':'검토 항목',limit?(second?'회복 여부':'요청량과 지연'):status],control);
     if(audit||limit){
       nodes.op.y=nodes.hub.y=nodes.review.y=312;
       nodes.op.x=226;nodes.review.x=781;
       wire('op','mid','A '+(limit?'완화 설정':'정책 적용'),control,[[262,286],[411,135]],[311,195,139,-45],true);
       wire('mid','hub','B '+(limit?'트래픽 관측':'로그 전송'),control,[[500,184],[500,273]],[593,230,145],true);
       line('hub','review','C '+(limit?'부하 추이':'이벤트 조회'),control,0,true);
       if(limit)wire('origin','mid','D 상태 피드백',control,[[844,150],[802,180],[638,180],[581,141]],[718,165,148],true);
       return;
     }
     if(bot){
       nodes.op={...nodes.op,k:'admin',name:'보안 담당자',sub:'보호 경로 설정'};
       nodes.hub={...nodes.hub,k:'agent',name:'봇 정책',sub:status};
       line('op','hub','A 보호 경로 지정',control,0,true);
       wire('hub','mid','B '+status,control,[[500,292],[500,264],[500,185]],[588,238,136],true);
       wire('mid','review','C 이벤트 확인',control,[[575,137],[836,314]],[768,244,152,34],true);
       return;
     }
     if(id==='afm'){
       nodes.op.k='file';nodes.op.name='네트워크 정책';nodes.op.sub='출발지와 포트';
       line('op','hub','A 규칙 지정',control,0,true);
       bridge('B VIP 정책 적용');
       wire('mid','review','C 연결 로그',control,[[570,137],[831,313]],[724,217,142,34],true);
       nodes.hub.k='fw';nodes.hub.name='AFM 정책';
       return;
     }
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
     apm:['@APM','BIG-IP APM','접근 정책','협력사 포털','사내 업무망','웹 포털','SSL VPN · ACL'],
     'xc-network-connect':['~XC','Network Connect','세그먼트 분리','공통 서비스망','운영 DB망','사내 DNS','운영 전용'],
     adsp:['~HTTP LB','F5 XC','원본 그룹 선택','BIG-IP VIP','NGINX','웹 페이지','/api'],
   };
   // The gateway is a set of capabilities, not a series of network hops.
   function gatewayPanel(small){
     const w=small?350:406, head=small?42:52, pitch=small?54:65;
     const bands=[
       ['lock','접근 제어','팀별 역할과 모델·도구 이용 권한',tone,true],
       ['ltm','Model Gateway','모델 선택 · 부하 분산 · 응답 캐시',blue,a],
       ['inspect','AI Guardrails','프롬프트 인젝션 탐지 · 민감정보 가림',blue,a],
       ['chain','MCP Gateway','도구별 권한 · 재고 조회 허용, 변경 차단',tone,b],
       ['chart','비용 관리','모델별 토큰 집계 · 팀별 예산 한도',tone,true],
       ['activity','모니터링과 감사','호출 주체 · 대상 · 처리 이력',tone,true]
     ];
     const h=head+pitch*bands.length+12;
     const shell=rect(0,0,w,h,white,'#aa9bdc',16,1.6)+block(0,0,w,head,'#483297',15)+
       block(0,head-15,w,15,'#483297',0)+glyph(30,head/2,'layers',25,white)+
       label(53,head/2+7,p.full,small?18:21,white,760,'start')+
       label(w-19,head/2+5,mode[0],small?13:15,'#ede9ff',650,'end');
     return shell+bands.map(([icon,title,detail,c,on],j)=>{
       const y=head+6+pitch*j,mid=y+pitch/2,accent=on?c:gray;
       const lane=j===1||j===2||j===3;
       const bg=!on?'#f6f7f9':c===blue?'#edf6ff':'#f4f1ff';
       return (lane?block(9,y+2,w-18,pitch-4,bg,9):'')+
         (j===5?block(18,y,w-36,1,'#dfdcec',0):'')+
         (on&&lane?block(9,y+10,4,pitch-20,c):'')+
         glyph(36,mid,icon,small?22:26,accent)+
         label(61,mid-3,title,small?15:18,on?(lane?c:ink):gray,740,'start')+
         label(61,mid+(small?16:19),detail,small?13.5:16,gray,500,'start');
     }).join('');
   }
   function gateway(){
     height=474;
     zones+=group(297,10,1,gatewayPanel(false));
     put('mid',500,230,N[2]);
     const labels=['요약 요청','모델 호출','요약문','요약 전달','조회 요청','도구 호출','재고 수량','결과 전달'];
     for(const j of [0,1]){
       const on=j?b:a, y=j?339:136, c=j?tone:blue, color=on?c:gray;
       const u='u'+j,dest='d'+j,suffix=j?'b':'a';
       put(u,87,y,N[j],c);
       put(dest,913,y,N[j+3],c);
       for(const [x,n] of [[87,N[j]],[913,N[j+3]]]){
         const [icon,name,detail]=n;
         const tint=!on?'#edf0f5':j?'#efeaff':'#e9f4ff';
         zones+=rect(x-80,y-78,160,156,on?white:'#f8f9fb',on?c:'#dce2ea',14,on?1.6:1);
         if(x<500){
           zones+=glyph(x-38,y-32,'user',28,color)+path('M'+(x-16)+' '+(y-32)+'h18m-5-5l5 5-5 5','none',color,2)+
             dot(x+34,y-32,25,tint)+glyph(x+34,y-32,icon,30,color)+
             label(x,y+21,name,18,on?ink:gray,720)+fit(x,y+49,detail,15,color,540,149);
         }else{
           zones+=glyph(x-51,y-49,icon,24,color)+label(x+13,y-43,name,17,color,720);
           const options=j?[['search','재고 조회'],['list','수량 변경']]:
             [['cloud','외부 모델 API'],['server','자체 호스팅 모델']];
           options.forEach(([mark,text],k)=>{
             const yy=y-3+44*k;
             zones+=block(x-70,yy-19,140,38,tint,7)+glyph(x-53,yy,mark,18,color)+
               fit(x+12,yy+5,text,14,on?ink:gray,620,107);
           });
         }
       }
       if(!on)continue;
       const leg=(n,from,to,x1,x2)=>{
         const back=n>2, yy=y+(back?23:-23);
         wire(from,to,n+suffix+' '+labels[4*j+n-1],c,[[x1,yy],[x2,yy]],[(x1+x2)/2,yy+(back?19:-19),112]);
       };
       leg(1,u,'mid',168,296);
       leg(2,'mid',dest,704,832);
       leg(3,dest,'mid',832,704);
       leg(4,'mid',u,296,168);
     }
     zones+=label(87,31,'사용자와 앱',16,gray,680)+label(913,31,'모델과 도구',16,gray,680);
   }
   function mobileGateway(){
     // Reflow the two lanes into columns. Keep the same link keys in both views.
     let body=group(5,115,1,gatewayPanel(true));
     for(const j of [0,1]){
       const x=j?269:91,on=j?b:a,c=on?(j?tone:blue):gray;
       for(const [y,n] of [[34,N[j]],[575,N[j+3]]]){
         body+=rect(x-84,y-30,168,60,on?white:'#f8f9fb',on?c:'#dce2ea',10,1.2)+
           glyph(x-61,y,n[0],24,c)+fit(x+14,y-3,n[1],14,c,710,116)+fit(x+14,y+16,n[2],12.5,gray,500,118);
       }
       if(!on)continue;
       for(const e of links.filter(l=>l.raw.endsWith(j?'b':'a'))){
         const step=Number(e.raw[0]),forward=step<3,top=step===1||step===4;
         const xx=x+(forward?-41:41),from=top?65:494,to=top?114:544;
         body+=flow(e.key,arrow([[xx,forward?from:to],[xx,forward?to:from]],c)+
           tag(xx,(from+to)/2,e.t,c,75,0,12));
       }
     }
     return svg('small',360,610,body);
   }
   function fork(){
     const [k,title,why,t1,t2,q1,q2]=forks[id],fan=d.layout==='fan',stack=id==='xc-app-stack';
     const load=id==='nginx-gcp',plus=id==='nginx-plus',net=id==='xc-network-connect';
     const spread=cfg.route==='both',alt=cfg.route==='b',mix=cfg.route==='top';
     const user=stack?['terminal','배포 도구','CI/CD']:['pc',N[0][1],N[0][2]];
     const front=load?'Google Cloud':stack?'배포 제어':fan?'요청 출발지':'서비스 접속';
     height=408;
     if(load||plus){
       area(341,28,645,357,load?'Google Cloud  ·  버전별 트래픽':'NGINX  ·  업스트림 풀',rear);
       if(load){
         const old=[1,.95,0][i];
         zones+=block(374,304,310,12,'#e6edf4',2)+block(374,304,310*old,12,blue,2)+block(374+310*old,304,310*(1-old),12,rear,2);
         note(528,342,'기존 '+Math.round(old*100)+'%    /    신규 '+Math.round((1-old)*100)+'%',ink,300);
       }
     }else if(stack||id==='xc-lb'||id==='adsp'){
       area(340,29,246,355,stack?'배포 제어':'원본 그룹 선택',blue);
       area(681,29,303,168,stack?'사전 검증':id==='adsp'?'데이터센터':'클라우드',rear);
       zones+=rect(681,213,303,169,white,rear,5,1)+block(749,367,168,28,white)+label(833,388,stack?'운영 환경':id==='adsp'?'클러스터':'본사 전산센터',17,rear,730);
     }else if(id==='apm'){
       area(16,28,968,166,'협력사  ·  포털만 허용',blue);
       zones+=rect(16,220,968,165,white,rear,5,1)+block(365,371,270,25,white)+label(500,391,'임직원  ·  네트워크 접근',17,rear,730);
       zones+=block(397,142,122,130,white);
     }else if(net){
       area(18,28,266,164,'개발 VPC',blue);
       zones+=rect(18,210,266,172,white,blue,5,1)+block(92,364,118,31,white)+label(151,388,'운영 VPC',17,blue,730);
       area(654,28,330,357,'연결을 허용한 망',rear);
     }else{
       area(15,28,274,357,front);
       area(622,28,362,357,'목적지',rear);
     }
     const c=stack?control:blue;
     put('mid',458,178,[k,title,why]);
     if(fan){
       const ks=net?['net','net']:['pc','pc'];
       for(let j=0;j<2;j++){
         const on=j?alt||mix||spread:!alt;
         put('u'+j,118,95+163*j,item(j,ks[j],on?'':'off'),blue);
         if(on){
           const ask=id==='apm'?(j?'계정 · 단말 확인':'협력사 인증'):net?'분리 경로':N[j][2];
           const reply=net?j&&!mix?'조회 결과':'DNS 응답':id==='apm'?(j?'VPN 응답':'포털 응답'):j?'주문 결과':'로그인 결과';
           pair('u'+j,'mid',(j?'1b ':'1a ')+ask,(j?'4b ':'4a ')+reply,blue);
         }
       }
     }else{
       put('user',117,178,user,blue);
       pair('user','mid',stack?'1 배포 명세':'1 HTTPS 요청',stack?'3 배포 상태':'4 응답',c,stack);
     }
     for(let j=0;j<2;j++){
       const active=j?b:a,fail=cfg.stop===j+3;
       const text=load?(j?['0%','5%','100%']:['100%','95%','0%'])[i]:plus?(fail?'점검 실패':!active?'정비 중':'정상'):
         stack?N[3+j][2]:id==='adsp'?(j?'쿠버네티스':'데이터센터'):N[3+j][2];
       const kind=id==='adsp'?(j?'@NGINX':'@LTM'):stack?'#Pod':net?(j?'db':'dns'):'srv';
       put('d'+j,859,95+163*j,[kind,j?t2:t1,text,fail?'bad':active?'':'off']);
       const ask=(j?'2b ':'2a ')+(load?text+' 분배':plus?'새 요청':j?q2:q1);
       if(active){
         if(stack)line('mid','d'+j,ask,rear,0,stack);
         else pair('mid','d'+j,ask,j?'3b 응답':'3a 응답',rear);
       }else if(fail)line('mid','d'+j,'H 상태 점검 실패',red,0,true);
     }
     if(net)note(450,345,'개발망 ↔ 운영망 분리',control,280);
     if(plus)note(450,345,'요청마다 한 서버 선택',gray,277);
   }
   function defense(){
     height=385;
     area(235,27,424,333,'상위망  ·  경로 전환',blue);area(683,27,300,333,'고객 네트워크',rear);
     put('in',96,175,['net','인터넷','보호 대역'],blue);
     put('isp',432,88,['network','기존 인터넷 회선',second?'우회 중':'기본 경로',second?'off':''],blue);
     put('scrub',432,263,['~DDoS','클라우드 정제',second?'정상 트래픽 선별':'전환 대기',second?'':'off']);
     put('dst',824,175,['network','고객망','서비스 대역']);
     const via=second?'scrub':'isp';
     line('in',via,second?'1 보호 경로 전환':'1 평시 유입');
     line(via,'dst',second?('2 GRE 복귀 예시'):'2 일반 전달',rear);
   }

   // Operation-specific labels. The dashed links are control or telemetry paths.
   const managers={
     bigiq:['pc','@LTM','srv','admin','@BIG-IQ','screen','VIP 접속','풀 멤버 선택','템플릿 선택','배포 결과','서비스 배포'],
     cis:['pc','@LTM',second?'network':'#Pod','file','#CIS','file','VIP 접속',second?'노드 IP로 전달':'파드 IP로 전달','엔드포인트 변경','작업 기록','풀 멤버 갱신'],
     'nginx-ingress':['pc','@NGINX','#Pod','file','#NIC','file',second?'/pay':'/orders','경로 일치','Ingress 갱신','상태 보고','설정 갱신'],
     'nginx-azure':['pc','~NGINX','srv','file','screen','admin','HTTPS','백엔드 전달','임계값 설정',third?'알림 발송':'지표 조회','지표 게시',true],
     'xc-client-side-defense':['app','pc','srv','file','~CSD','admin','스크립트 로드','외부 통신','기준 대조','통신 내역 검토','관찰 결과',true],
     'xc-customer-edge':['pc','@CE','srv','admin','~XC','@CE','내부 VIP','포털 요청','정책 선택','지점 배포','현장 정책 배포'],
     'xc-app-connect':['app','~LB','srv','db','~XC','file','재고 API','서버 선택','서버 목록','풀 구성','원본 목록 반영']
   };
   function manager(){
     const [l,m,r,op,ctrl,view,t1,t2,t3,t4,t5,down]=managers[id],deny=cfg.stop===1;
     const kube=['cis','nginx-ingress'].includes(id);
     const side=['xc-app-connect','xc-customer-edge','bigiq'].includes(id);

     if(kube){
       height=455;
       if(id==='cis'){
         area(18,28,623,178,'클러스터 외부  ·  BIG-IP',blue);
         area(664,28,318,178,'Kubernetes',rear);
         area(18,255,964,175,'클러스터 제어 영역',control,224);
       }else{
         area(320,26,663,406,'Kubernetes 클러스터',rear);
         zones+=block(341,226,617,1,'#c5d2de');
         note(805,212,d.lanes[0],blue,261);note(805,255,d.lanes[1],control,261);
       }
     }else if(side){
       height=433;
       area(15,29,970,382,d.lanes[0]+'  /  '+d.lanes[1],blue);
       zones+=block(27,211,947,1,'#ccdbe5');
       note(183,240,'관리 연결',control,155);
     }else planes(d.lanes[0]+'  ·  데이터 경로',d.lanes[1]+'  ·  관측 경로');
     const state=on=>on?'':'off';
     put('client',113,103,item(0,l,state(a)),blue);put('mid',500,103,item(1,m,deny?'bad':''));
     put('origin',887,103,item(2,r,state(a&&!deny)),rear);
     put('op',113,335,item(3,op,state(b)),control);
     put('hub',500,335,item(4,ctrl,state(b)),control);
     put('view',887,335,item(5,view,state(b)),control);
     if(side){
       nodes.op.x=852;nodes.view.x=148;
     }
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
       else line('hub','view','C '+t4,control,0,true);
       bridge('B '+t5,down);
     }else note(302,339,'관리 경로',gray,180);
   }
   const twins={
     'xc-dns':[['pc','dns','~DNS','이름 질의','A 레코드 조회','IP 응답','IP 반환'],['pc','@VIP','srv','HTTPS 접속','웹 요청','웹 응답','페이지 반환']],
     'xc-dns-lb':[['pc','dns','~DNS LB','이름 질의','주소 선택 요청',third?'복구 센터 IP':'주 센터 IP','VIP 반환'],['pc','@VIP','srv','새 HTTPS 연결','웹 요청','웹 응답','HTTPS 응답']],
     'xc-synthetic-monitoring':[['~HTTP','srv','screen','HTTPS 검사','본문 비교'],['~DNS','dns','screen','A 레코드 질의','IP 비교']],
     'xc-overview':[['pc','~RE','srv','공개 VIP','원본 요청','원본 응답','HTTPS 응답'],['pc','@CE','srv','내부 VIP','사내 연결','내부 응답','결과 전달']],
     'ai-security':[['~TEST','~RULE','~AI','위반 사례','승인 규칙','','',true],['pc','~AI','brain','질문','연락처 가림','답변','결과 전달']],
     'nginx-one':[['file','@NGINX','srv','구성 선택','VM 배포','','',true],['file',second?'#NIC':'#NGF','#K8s','구성 선택','클러스터 배포','','',true]],
     ve:[['pc','@VE','srv','외부 vNIC',third?'포트 그룹 오류':'내부 vNIC',third?'':'서버 응답',third?'':'VIP 응답'],['admin','network','screen','관리망 접속','관리 화면 조회','설정 정보','조회 결과',true]],
     cne:[['pc',second?'#CNF':'#BNK',second?'net':'#Pod',second?'가입자 IP':'웹 요청',second?'주소 변환':'파드 선택','응답','결과 전달'],['terminal','#eBPF','screen','통신 정보','지표 집계','','',true]],
     ebpf:[['app','#Pod','#Pod','주문 호출','재고 확인','수량 응답','주문 결과'],['terminal','#eBPF','screen','커널 이벤트','연결 분석','','',true]],
     automation:[['terminal','@DO','@AS3','초기 구성','완료 후 별도 호출','','',true],['@BIG-IP','@TS','screen','통계 · 이벤트','외부 전송','','',true]]
   };
   function parallel(){
     const tenant=id==='ve',container=['cne','ebpf'].includes(id);
     const focusLane=!a||!b;
     const one=focusLane&&!tenant&&!container;
     const dnsMode=id==='xc-dns'||id==='xc-dns-lb';

     if(tenant){
       height=458;
       area(354,28,292,401,'가상화 호스트',tone);
       zones+=block(370,226,260,1,'#c3d1e4');
       note(500,212,'외부 · 내부 vNIC',blue,250);
       note(500,258,'관리 전용 NIC',rear,250);
     }else if(container){
       height=455;
         area(id==='ebpf'?16:336,27,id==='ebpf'?967:647,178,id==='ebpf'?'서비스 간 호출':second?'가입자 트래픽':'애플리케이션 경로',blue);
         area(16,257,627,175,'노드  ·  커널 관측',rear);
         if(b)wire('mid0','left1','A 관측 지점',control,[[437,175],[368,226],[113,226],[113,292]],[255,211,165],true);
     }else if(one){
       height=318;
       const row=b?1:0;
       area(16,29,968,259,d.lanes[row],b?rear:blue);
       if(dnsMode)note(500,257,b?'웹 연결은 DNS 서버를 거치지 않습니다.':'아직 웹 서버에는 연결하지 않습니다.',gray);
       else note(500,257,detailForLane(id,row),gray);
     }else if(dnsMode){
       height=445;
       area(335,29,647,169,'이름 해석  ·  DNS',blue);
       area(335,248,647,175,'애플리케이션 접속  ·  HTTPS',rear);
       wire('left0','left1','Q 응답 주소 사용',control,[[113,187],[113,293]],[210,238,166],true);
     }else planes(...d.lanes);
     function detailForLane(product,row){
       return ({'xc-overview':row?'업무 트래픽은 고객 지점 내부에서 처리':'인터넷 공개 서비스  ·  지역 엣지에서 보호',
        'nginx-one':'구독 항목에서 배포 구성을 선택하는 예시',
        'xc-synthetic-monitoring':row?'DNS 주소 비교  ·  웹 점검과 독립 실행':'응답 코드와 본문 내용을 각각 확인',
        automation:row?'운영 정보 수집  ·  서비스 배포와 독립 실행':'배포 시스템이 DO와 AS3를 순서대로 호출',
        'ai-security':row?'사내 이용자의 외부 AI 접속':'운영 반영 전 규칙 준비'})[product]||titleForLane(row);
     }
     function titleForLane(row){return d.lanes[row]}
     twins[id].forEach(([l,m,r,q,f,ret,back,mgmt],j)=>{
       const on=j?b:a,y=one?137:j?335:103,abc=j?'B':'A',c=mgmt?control:j?rear:blue;
       if(one&&!on)return;
       const keys=['left'+j,'mid'+j,'right'+j],start=j*3;
       [l,m,r].forEach((k,n)=>{
         const idx=start+n,status=cfg.stop===idx?'bad':!on||cfg.stop===idx-1?'off':'';
         put(keys[n],[113,500,887][n],y,item(idx,k,status),c);
       });
       const [u,v,z]=keys;
       if(!on){
         if(tenant||container)note(281,y+3,'별도 경로',gray,132);
         return;
       }
       const prefix=j&&a&&['xc-dns','xc-dns-lb'].includes(id)?4:0;
       const no=n=>mgmt||(a&&b&&!['xc-dns','xc-dns-lb'].includes(id))?abc+n+' ':n+prefix+' ';
       pair(u,v,no(1)+q,back?no(4)+back:'',c,mgmt);
       if(id==='automation'&&!j&&cfg.stop!==1){
         wire(u,z,'A2 AS3 별도 호출',control,[[155,y+24],[240,y+24],[240,y+87],[764,y+87],[764,y+25],[824,y+25]],[683,y+67,155],true);
       }else if(cfg.stop===start+1)note(708,y+6,'후속 배포 보류',red,190);
       else pair(v,z,no(2)+f,ret?no(3)+ret:'',cfg.stop===start+2?red:c,mgmt);
     });
     if(id==='automation'&&!one)note(500,225,'배포 시스템이 DO와 AS3를 각각 호출',control);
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
           line(from,key,idx===0?(j?'B1 공통 관리':'A1 별도 확인'):(j?'B2 공통 관리':'A2 별도 확인'),c,0,true);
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
     'nginx-local':[['admin','@NIM','inspect','agent','@NGINX'],'내부 운영망','관리 대상 서버','변경 등록','구문 검증','승인 후 게시','설정 적용'],
     'ai-remediate':[['file','~Rule','inspect','admin','~AI'],'평가 결과와 규칙 검증','승인과 정책 적용','위반 결과','규칙 후보','시험 결과','승인 후 적용'],
     as3:[['file','code','inspect','@AS3','screen'],'배포 전 검사','BIG-IP 배포와 확인','선언 입력','사전 검증','deploy','VIP 테스트']
   };
   function build(){
     const [icons,top,low,...labels]=builds[id],end=cfg.stop??4;
     if(id==='as3'){
       height=328;
       area(14,28,567,272,top,blue);area(609,28,377,272,low,rear);
       icons.forEach((k,j)=>put('n'+j,101+199*j,153,item(j,k,end<j?'off':cfg.stop===j?'bad':''),j<=2?blue:rear));
       for(let j=1;j<=end;j++){
         const x=101+199*(j-1);
         wire('n'+(j-1),'n'+j,j+' '+labels[j-1],j===cfg.stop?red:j<3?blue:rear,[[x,116],[x,89],[x+199,89],[x+199,116]],[x+99,70,174]);
       }
       note(500,272,mode[0]+'  ·  '+N[cfg.focus][2],cfg.stop===undefined?tone:red);
       return;
     }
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
     if(end===0)wire('n0','n0','1 대상 제외',red,null,[112,52,156]);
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
     const c=j=>j===cfg.focus?rear:blue;
     if(id==='ai-red-team'){
       height=459;
       area(184,27,630,405,title,tone);
       icons.forEach((k,j)=>put('n'+j,[90,500,910,500][j],[200,95,200,322][j],item(j,k),c(j)));
       line('n0','n1','1 '+names[0],c(1));
       line('n1','n2','2 '+names[1],c(2));
       wire('n2','n3','3 '+names[2],c(3),[[848,224],[569,323]],[726,289,156,-19.5]);
       wire('n3','n0','4 '+names[3],c(0),[[431,323],[152,224]],[274,291,156,19.5],true);
       note(500,215,mode[0],tone,268);
       note(500,240,N[cfg.focus][2],gray,268);
       return;
     }
     if(id==='xc-managed'){
       height=433;
       area(15,26,437,385,'F5 관제 및 운영',blue);
       area(548,26,437,385,'고객 승인과 공동 검토',rear);
       icons.forEach((k,j)=>put('n'+j,j%2?811:189,j<2?102:300,item(j,k),j%2?rear:blue));
       line('n0','n1','1 '+names[0],blue);
       wire('n1','n2','2 '+names[1],rear,[[755,119],[211,263]],[615,181,176,-15]);
       line('n2','n3','3 '+names[2],blue);
       wire('n3','n0','4 '+names[3],control,[[760,283],[241,124]],[352,143,164,17],true);
       zones+=block(277,362,446,33,white);
       note(500,383,mode[0]+'  ·  '+N[cfg.focus][2],tone,426);
       return;
     }
     height=426;
     area(15,27,970,377,title,tone);
     icons.forEach((k,j)=>put('n'+j,[212,787,787,212][j],j<2?86:305,item(j,k),cfg.focus===j?tone:blue));
     line('n0','n1','1 '+names[0],c(1));
     wire('n1','n2','2 '+names[1],c(2),[[787,166],[787,265]],[866,214,133]);
     line('n2','n3','3 '+names[2],c(3));
     wire('n3','n0','4 '+names[3],c(0),[[212,265],[212,166]],[132,214,136],true);
     note(500,209,mode[0],tone,290);note(500,235,N[cfg.focus][2],gray,290);
   }
   if(p.plans)adoption();
   else if(id==='case-s3')objectStorage();
   else if(id==='case-omnissa')horizon();
   else if(id==='ai-gateway')gateway();
   else if(id==='pqc')tls();
   else if(id==='xc-network'||(id==='xc-waap'&&cfg.art==='areas'))edges(a,b,id==='xc-waap');
   else if(cfg.art)portfolio();
   else if(id==='xc-cdn'||id==='nginx-oss')cache();
   else if(id==='xc-ddos')defense();
   else if(id==='insight'||id==='nginx-console')observe();
   else if(policies[id])policy();
   else if(forks[id])fork();
   else if(managers[id])manager();
   else if(twins[id])parallel();
   else if(builds[id])build();
   else if(cycles[id])cycle();
   else throw Error('No architecture for '+id);

   // Number once, before drawing either layout. A single active branch needs no suffix.
   const flow=(key,art)=>'<g data-flow="'+key+'">'+art+'</g>';
   const seen=new Set();
   for(const e of links){
     const root=e.raw.match(/^([0-9]+)[ab]$/)?.[1];
     e.key=root&&!links.some(o=>o!==e&&o.raw.startsWith(root))?root:e.raw;
     if(e.key==='D'&&!links.some(o=>o.raw==='C'))e.key='C';
     if(!/^(?:[0-9]+[ab]?|[A-Z][1-9]?)$/.test(e.key)||seen.has(e.key))throw Error('Invalid step '+id+' '+i+' '+e.key);
     seen.add(e.key);
     e.t=e.key+' '+e.title;
     if(e.points)wires+=flow(e.key,arrow(e.points,e.c,e.dash));
     const [x,y,max,angle]=e.xy;
     stamps+=flow(e.key,tag(x,y,e.t,e.c,max,angle));
   }
   links.sort((x,y)=>x.key.localeCompare(y.key,'en',{numeric:true}));
   const copy=describeFlow(p,i,nodes,links);
   const steps=links.map(({a,b,raw,key,title,c})=>{
     const text=copy[raw];
     if(!text||text.includes('undefined'))throw Error('Missing step '+id+' / '+i+' / '+raw);
     const source=nodes[a].name,target=nodes[b].name;
     return {key,title,text,c,route:a===b?source:source+' → '+target};
   });

   const desc=mode[0]+'. '+mode[1]+' '+links.map(e=>nodes[e.a].name+' → '+nodes[e.b].name+' ('+e.t+')').join('. ');
   const svg=(kind,w,h,s)=>'<svg class="map-'+kind+'" viewBox="0 0 '+w+' '+h+'" role="img" aria-label="'+esc(desc)+'" xmlns="http://www.w3.org/2000/svg">'+s+'</svg>';
   const gatewayView=id==='ai-gateway';
   const devices=gatewayView?'':Object.values(nodes).map(n=>device(n)).join('');
   const wide=svg('wide',1000,height,zones+wires+stamps+devices+extras);
   const result=narrow=>compact==='scene'?{html:wide+narrow,steps}:compact?narrow:wide+narrow;
   if(gatewayView)return result(mobileGateway());
   // Collapse opposite directions into a single row, preserving both step numbers.
   const rows=[];
   for(const e of links){
     const pair=rows.find(row=>!row.rev&&row.a===e.b&&row.b===e.a);
     if(pair)pair.rev=e;else rows.push({...e});
   }
   rows.sort((a,b)=>(parseInt(a.t)||99)-(parseInt(b.t)||99));
   const mobile=rows.map(({a,b,c,t,dash,rev,key},j)=>{
     const y=40+j*111;
     const left=nodes[a],right=nodes[b];
     const leg=(from,to,dy,title,color,dotted)=>arrow([[from,y+dy],[to,y+dy]],color,dotted)+tag(180,y+dy+(dy>0?17:-17),title.replace('iControl REST  ·  TCP 443','REST · TCP 443').replace('메타데이터  ·  TCP 6514','TLS · TCP 6514').replace('TCP / TLS → VIP:443','TLS → VIP:443'),color,152,0,13);
     return (j?block(8,y-43,344,1,'#dfe6ef'): '')+
       device({...left,x:53,y},true)+device({...right,x:307,y},true)+
       flow(key,leg(99,261,rev?-9:1,t,c,dash))+(rev?flow(rev.key,leg(261,99,16,rev.t,rev.c,rev.dash)):'');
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
   // A sequence view avoids repeating the same appliance for every exchange.
   function timeline(ids){
     const names=ids.map(k=>nodes[k]);
     const x=k=>59+242*ids.indexOf(k)/(ids.length-1);
     const bottom=103+links.length*51;
     let body=names.map(n=>{
       const xx=x(n.id);
       return '<path d="M'+xx+' 100 V'+(bottom-3)+'" stroke="#c2cfdd" stroke-dasharray="3 4"/>'+
         device({...n,x:xx,y:37},true);
     }).join('');
     links.forEach(({a,b,c,t,key,dash},j)=>{
       const y=135+j*51,s=x(a),end=x(b),dir=end>s?1:-1;
       body+=flow(key,arrow([[s,y],[end-dir*2,y]],c,dash)+dot(s,y,3.6,c)+
         tag((s+end)/2,y-17,t.replace('TCP / TLS → VIP:443','TLS → VIP:443'),c,Math.abs(s-end)>150?220:155,0,13));
     });
     return svg('small',360,bottom+8+idle.length*43,body+group(0,bottom+8-base,1,states));
   }
   const active=[...new Set(links.flatMap(e=>[e.a,e.b]))].sort((u,v)=>nodes[u].x-nodes[v].x);
   let narrow;
   if(active.length===1){
     narrow=svg('small',360,117,device({...nodes[active[0]],x:74,y:51},true)+flow(links[0].key,tag(230,50,links[0].t,red,176)));
   }else if(active.length<=3&&links.length>=3&&!['pqc'].includes(id)){
     narrow=timeline(active);
   }else narrow=svg('small',360,base+idle.length*43,mobile+states);
   return result(narrow);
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
 function sequence(p,i,steps){
   const title=p.brochure.modes[i][0];
   const list=steps.map(({key,title,text,route,c})=>
     `<li><button type="button" data-step="${key}" aria-pressed="false" style="--step:${c}">
        <span class="step-num">${key}</span><span class="step-body"><b>${esc(title)}</b><small>${esc(route)}</small></span>
        <span class="step-desc">${esc(text)}</span>
      </button></li>`).join('');
   const has=pattern=>steps.some(s=>pattern.test(s.key));
   const hint=[
     has(/^\d+[ab]$/)?'같은 번호의 a와 b는 서로 다른 경로입니다.':'',
     has(/^A1$/)&&has(/^B1$/)?'A와 B는 각각 번호순으로 읽습니다.':'',
     has(/^Q$/)?'Q는 DNS 응답을 다음 연결에 사용하는 지점입니다.':
       has(/^T$/)?'T는 통신 전에 CE가 연결하는 터널입니다.':
       has(/^\d/)&&has(/^[A-Z]$/)?'문자 표시는 서비스 요청과 별개로 진행되는 동작입니다.':''
   ].filter(Boolean).join(' ');
   return `<h3>처리 순서 <em>${esc(title)}</em></h3>${hint?`<p class="step-key">${hint}</p>`:''}<ol>${list}</ol>`;
 }
 function fortiGuide(){
   const rows=[
    ['Gi1/0/1','BIG-IP 1.3','Trunk','100, 101, 200, 201','양방향 · Tagged'],
    ['Gi1/0/11','A · port3','Access','100','From BIGIP → A'],
    ['Gi1/0/12','A · port4','Access','101','To BIGIP ← A'],
    ['Gi1/0/13','B · port3','Access','200','From BIGIP → B'],
    ['Gi1/0/14','B · port4','Access','201','To BIGIP ← B']
   ];
   const steps=[
    ['스위치와 두 장비 연결','SW-01 → VLAN / Interface', 'VLAN 100·101·200·201을 만들고 Gi1/0/1에 네 VLAN을 모두 Tagged로 허용합니다. Gi1/0/11~14는 위 표대로 Access VLAN과 PVID를 일치시킵니다. FortiGate A와 B 각각 port3와 port4를 투명하게 통과하는 독립 인라인 쌍으로 구성하고 테스트 트래픽과 상태 점검을 허용합니다. 두 장비는 HA 쌍이 아닙니다.','100과 101 또는 200과 201을 스위치 내부에서 직접 연결하지 않습니다. 검사망에 별도 게이트웨이나 SVI를 만들지 않습니다.'],
    ['BIG-IP 네트워크 준비','Network → VLANs → VLAN List → Create','단말망 client10은 Tag 10, 1.1 Untagged로, 외부망 wan20은 Tag 20, 1.2 Untagged로 준비합니다. 각 연결의 반대편은 해당 Access VLAN입니다. Network → Self IPs에서 양쪽 주소를 확인하고 Routes에서 외부 기본 경로를 확인합니다. 검사 VLAN 네 개는 아래 서비스 단계에서 생성하므로 여기서 중복 생성하지 않습니다.','단말의 외부 웹 요청이 BIG-IP를 경유해야 합니다. 1.3은 BIG-IP에서 보이는 데이터 인터페이스 예시입니다. 테넌트 환경은 할당된 VLAN과 인터페이스를 먼저 확인하세요.'],
    ['아웃바운드 토폴로지 생성','SSL Orchestrator → Configuration → Topologies → Add','초기 설정이 끝난 장비에서 새 토폴로지를 추가합니다. Name에 corpWeb, Protocol에 TCP, IP Family에 IPv4를 선택합니다. SSL Orchestrator Topologies에서 L3 Outbound를 선택하고 Save & Next로 진행합니다.','클라이언트가 명시적 프록시를 지정하지 않는 Transparent 구성입니다. 기존 토폴로지와 수신 VLAN·포트·출발지 조건이 겹치는지 확인하세요.'],
    ['인증서와 신뢰 경로 지정','SSL Configurations → Client-side SSL / Server-side SSL','Client-side의 CA Certificate Key Chain 항목에서 편집 아이콘을 누르고 승인된 실습용 서명 CA 인증서와 대응 키를 선택합니다. Server-side의 Trusted Certificate Authorities에는 원본 서버 인증서를 검증할 신뢰 번들을 선택하고 Save & Next를 누릅니다.','단말에 실습 CA의 공개 신뢰 체인을 먼저 배포하세요. 일반 Certificate Key Chain과 CA Certificate Key Chain을 구분합니다.'],
    ['FortiGate 서비스 한 개 만들기','Services List → Add → Generic Inline Layer 2 → Add','Name에 fgtL2를 입력합니다. Network Configuration에서 Add를 누릅니다. A와 B를 서로 다른 서비스로 만들면 체인에서 직렬 검사될 수 있습니다. 이 예에서는 서비스 한 개 안에 연결 두 개를 만듭니다.','From BIGIP VLAN은 장비로 보낼 때, To BIGIP VLAN은 장비에서 돌아올 때 쓰는 VLAN입니다.'],
    ['A와 B의 VLAN 쌍 입력','Network Configuration → Add → Create New','각 행의 From과 To 모두 Create New를 선택하고 아래 이름·인터페이스·Tag를 입력합니다. A 입력 후 Ratio 1 → Done을 누르고, 같은 서비스에서 Add를 다시 눌러 B도 Ratio 1 → Done으로 저장합니다. 기존 VLAN이 있으면 Use Existing을 선택해 같은 방향으로 매핑합니다.','양쪽 모두 1.3을 사용하지만 Tag는 네 개가 서로 다릅니다. 스위치가 FortiGate 방향에서 태그를 제거합니다.'],
    ['상태 점검과 장애 정책 선택','Service Properties → Device Monitor / Service Down Action','Device Monitor는 gateway_icmp를 시작점으로 사용합니다. 두 멤버가 모두 내려갔을 때 검사를 생략하지 않도록 이 예시는 Reset을 선택합니다. Enable Port Remap은 끄고 원래 포트를 유지합니다. 서비스 저장 후 Services List에서 Save & Next로 이동합니다.','평문 HTTP가 443으로 전달되는 경우 FortiGate의 검사 정책과 프로토콜 판별을 확인합니다. ICMP 모니터가 실제 검사 동작까지 보장하지는 않습니다.'],
    ['서비스 체인 지정','Service Chain List → Add','Name에 chainFgt를 입력합니다. Available Services 목록에서 fgtL2를 선택해 Selected Service Chain Order로 한 번만 이동합니다. Save 후 Save & Next를 누릅니다.','체인에는 서비스 1개, 서비스 아래에는 멤버 2개가 표시되어야 합니다. Ratio 1:1은 세션마다 번갈아 가거나 바이트가 정확히 반분된다는 뜻은 아닙니다.'],
    ['실습 정책 연결','Security Policy → Add','이름을 testWeb으로 지정하고 Client IP Subnet Match 조건에 테스트 단말 한 대만 지정합니다. 예시 주소는 192.0.2.25/32입니다. Action은 Allow, SSL Forward Proxy Action은 Intercept, Service Chain은 chainFgt를 선택합니다. 규칙 저장 후 Save & Next로 진행합니다.','승인된 예외 규칙은 유지하고 광범위한 기본 규칙보다 먼저 실습 조건이 일치하는지 확인합니다. 실제 단말 주소로 바꾸세요.'],
    ['수신 범위와 외부 경로 제한','Interception Rule → Egress Settings','Source Address는 테스트 단말 /32, Destination Address/Mask는 승인된 실습 서버 /32, Port는 443으로 제한합니다. VLANs는 client10만 선택하고 Security Policy Settings에서 앞서 만든 정책을 지정합니다. Egress Settings는 외부 Self IP로 응답을 받을 수 있는 이 예시에서 Automap과 Default Route를 선택합니다.','수신 VLAN에 검사망이나 wan20을 넣지 않습니다. 외부로 나가는 기본 경로가 wan20을 통하는지 확인합니다.'],
    ['배포와 정상 동작 확인','Log Settings → Summary → Deploy','필요한 정책 로그만 선택한 뒤 Summary에서 대상 주소, 수신 VLAN, 체인과 네 태그를 재확인합니다. 승인된 실습 환경에서 Deploy를 누르고 배포 성공과 두 멤버의 상태를 확인합니다. 실제 웹 요청은 서로 다른 새 TCP 연결로 여러 번 보냅니다.','A가 선택된 연결은 Gi1/0/11과 12에서, B는 13과 14에서 트래픽을 확인합니다. 모니터 패킷과 구분해 정책 로그, FortiGate 세션, 응답 코드를 함께 대조하세요.'],
    ['이상 시 점검과 원복','SSL Orchestrator → Configuration → 대상 Topology','한쪽만 Down이면 그 멤버의 송신·복귀 VLAN, PVID, 포트 쌍과 ICMP 허용 여부를 확인합니다. 둘 다 Down이면 Gi1/0/1 허용 목록과 1.3 상태를 먼저 봅니다. TLS 오류는 단말의 CA 신뢰와 서버 인증서 검증 결과를 분리해 확인합니다.','테스트 종료 시 기존 트래픽 경로와 정책을 작업 전 상태로 복구합니다. 새 실습 토폴로지만 의존성을 확인해 해제하고, 공유 서비스와 기존 VLAN은 유지합니다. 원래 경로에서 재접속을 확인하세요.']
   ];
   const table=(heads,records)=>'<div class="fg-table"><table><thead><tr>'+heads.map(h=>'<th scope="col">'+h+'</th>').join('')+'</tr></thead><tbody>'+records.map(row=>'<tr>'+row.map((v,k)=>'<td data-field="'+heads[k]+'">'+v+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>';
   const member=table(['멤버','From BIGIP VLAN','To BIGIP VLAN','Ratio'],[['A','fgtAin · 1.3 · Tag 100','fgtAout · 1.3 · Tag 101','1'],['B','fgtBin · 1.3 · Tag 200','fgtBout · 1.3 · Tag 201','1']]);
   return '<section class="fg-lab"><h3>SW-01 포트별 VLAN 구성</h3><p>요청 방향 기준입니다. 응답은 반대로 흐릅니다. 사용자망과 외부망은 검사 전용 트렁크와 분리합니다.</p>'+
     table(['스위치 포트','연결 대상','모드','VLAN ID','전달 방향'],rows)+
     '<div class="fg-note"><b>예시 경로 · A 선택 시</b><br>BIG-IP 1.3 → 태그 100 → Gi1/0/11 → A port3 → A port4 → Gi1/0/12 → 태그 101 → BIG-IP 1.3</div>'+
     '<h3>SSLO GUI 설정 순서</h3><p>F5 Guided Configuration 기준 예시입니다. 설치된 SSLO 패키지에 따라 메뉴 이름과 순서가 다를 수 있습니다. 시작 전에 기존 구성과 경로를 백업하고 SSL Orchestrator 초기 설정 및 인증서 준비를 완료하세요.</p>'+
     steps.map(([title,menu,body,check],j)=>'<details'+([0,5].includes(j)?' open':'')+'><summary><b>'+String(j+1).padStart(2,'0')+'</b>'+title+'</summary><div><strong>'+menu+'</strong><p>'+body+'</p>'+(j===5?member:'')+'<p class="fg-check">'+check+'</p></div></details>').join('')+
     '<p>F5 공식 가이드　<a target="_blank" rel="noopener" href="https://clouddocs.f5.com/sslo-deployment-guide/chapter2/page2.3.html">L3 Outbound ↗</a>　<a target="_blank" rel="noopener" href="https://clouddocs.f5.com/sslo-deployment-guide/chapter3/page3.1.html">Inline Layer 2 ↗</a></p></section>';
 }
 function frame(p,i,large=false){
   const {html,steps}=visual(p,i,'scene');
   return `<div class="blueprint" data-mode-id="${i}">
    <div class="blueprint-head">${modeBar(p,i)}${large?'':`<button class="show-map" data-action="open-map" aria-label="개념도 크게 보기"><svg viewBox="0 0 24 24" width="17" height="17" aria-hidden="true">${glyph(12,12,'expand',22)}</svg>크게 보기</button>`}</div>
    <div class="map-window"><div class="map-graphics">${html}</div></div>

    <div class="map-note" aria-live="polite">${note(p,i)}</div>
    <section class="b-sequence" aria-label="시나리오별 처리 순서">${sequence(p,i,steps)}</section>
    ${!large&&p.id==="sslo"?'<div class="fg-slot">'+(i===2?fortiGuide():"")+"</div>":""}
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
 function references(p){
   const data=p.brochure;
   if(p.slug){
     const scenario=examples.find(s=>s.slug===p.slug);
     const products=scenario.steps.map(([id,text])=>`<div><a href="#product/${id}" target="_blank" rel="noopener">${esc(byId.get(id).name)} ${icon('outside')}</a><p>${esc(text)}</p></div>`).join('');
     const external=p.refs.map(([title,url])=>`<a href="${esc(url)}" target="_blank" rel="noopener">${esc(title)} ${icon('outside')}</a>`).join('');
     return `<section class="case-roles"><h3>구성 제품과 역할</h3>${products}</section><div class="b-references">${external}</div>`;
   }
   const cases=examples.filter(s=>s.steps.some(([id])=>p.id===id));
   const related=(p.companions||[]).map(id=>byId.get(id)).filter(Boolean);
   const links=[docs[p.id],...(p.sources||[]),[({dns:'GSLB 센터 선택','xc-mobile-app-shield':'Mobile App Shield 개요'})[p.id]||data.manual,p.guide],data.url&&[data.extra,data.url]].filter(Boolean);
   const link=(href,text)=>`<a href="${esc(href)}" target="_blank" rel="noopener">${esc(text)} ${icon('outside')}</a>`;
   return `<section class="b-resources">
    ${related.length?`<h3>연관 솔루션</h3><div class="b-related">${related.map(item=>`<a href="#product/${item.id}" target="_blank" rel="noopener"><b>${esc(item.name)} ${icon('outside')}</b><span>${esc(item.tagline)}</span></a>`).join('')}</div>`:''}
    ${cases.length?`<div class="b-references"><b>도입 시나리오</b>${cases.map(s=>link(guideURL(s.guide),s.title)).join('')}</div>`:''}
    <div class="b-references"><b>공식 자료</b>${links.map(([title,url])=>link(url,title)).join('')}</div>
    ${p.id==='pqc'?link('#compare/ltm,xc-lb,nginx-plus','LTM · XC · NGINX 적용 조건 비교'):''}
    ${p.category==='xc'&&p.id!=='xc-overview'?link('#product/xc-overview','F5 XC 전체 소개'):''}
   </section>`;
 }
 function checks(p){
   const row=(symbol,title,text)=>`<div><dt>${icon(symbol)}${title}</dt><dd>${esc(text)}</dd></div>`;
   if(!p.limit||!p.success){
     return `<section class="b-check"><h3>설계와 검증</h3><dl class="checks">${row('layers','설계 시 확인',p.brochure.design||p.check)}${row('target','PoC 검증',p.verify)}</dl></section>`;
   }
   return `<section class="b-check b-assessment"><h3>도입 전 확인 사항</h3>
     <dl class="checks">${row('layers','설계 조건',p.check)}${row('shield','기술적 제약',p.limit)}</dl>
     <h3>PoC 검증 방법</h3>
     <dl class="b-proof">${row('target','시험 방법',p.verify)}${row('check','성공 기준',p.success)}</dl>
   </section>`;
 }
 function adoptionBody(p,s,i,print){
   const roles=s.steps.map(([id,text,role])=>`<div>${id&&!print?`<a href="#product/${id}" target="_blank" rel="noopener">${esc(role)} ${icon('outside')}</a>`:`<b>${esc(role)}</b>`}<p>${esc(text)}</p></div>`).join('');
   const refs=p.refs.map(([label,url])=>`<a href="${esc(url)}" target="_blank" rel="noopener">${esc(label)} ${icon('outside')}</a>`).join('');
   return `<div class="brochure adoption">
     <header class="b-hero">
       <div class="case-meta">${s.code}　${esc(s.sector)}　·　가상 설계 예시</div>
       <h2 id="detail-title">${esc(s.title)}</h2><p class="b-deck">${esc(s.goal)}</p>
     </header>
     <section class="b-drawing"><h3>${esc(p.brochure.mapTitle)}</h3>${frame(p,i)}</section>
     <section class="case-roles"><h3>솔루션별 역할</h3>${roles}</section>
     <section class="case-reviews"><h3>검토 포인트</h3>
       <p>${esc(s.note)}</p>${s.context?`<p>${esc(s.context)}</p>`:''}
       ${s.flags.map(x=>`<p class="case-flag">${esc(x)}</p>`).join('')}
     </section>
     ${!print&&s.reviews?.length?`<section class="confirmed"><h3>공식 자료 대조 결과</h3>${findings(s)}</section>`:''}
     ${!print&&p.slug==='s3'?`<details class="case-index"><summary>S3 구성과 점검 방법</summary><p>${esc(p.brochure.intro)}</p>${p.brochure.features.map(([,t,v])=>`<p><b>${esc(t)}</b>　${esc(v)}</p>`).join('')}<p>${esc(p.brochure.design)}</p><p>${esc(p.verify)}</p></details>`:''}
     ${print?'':`<div class="b-references">${refs}</div>`}
     <div class="b-bottom"><b>F5 Solution Hub</b><span>가상 설계 예시 · 2026-12-24</span></div>
   </div>`;
 }
 function body(p,print=false){
   const data=p.brochure;

   const selected=print?Number($('detail').querySelector('.blueprint')?.dataset.modeId||0):0;
   const scenario=p.slug&&examples.find(s=>p.slug===s.slug);
   if(scenario?.code)return adoptionBody(p,scenario,selected,print);
   const [top,main,tail]=data.headline;
   const tiles=(list)=>list.map(([k,title,text])=>`<li><svg viewBox="0 0 24 24" class="ic" aria-hidden="true">${glyph(12,12,k,23,'currentColor')}</svg><div><b>${esc(title)}</b><p>${esc(text)}</p></div></li>`).join('');
   return `<div class="brochure">
    <header class="b-hero">
      <div class="b-identity"><h2 id="detail-title">${esc(p.name)}</h2>${p.full!==p.name?' <span>'+esc(p.full)+'</span>':''}</div>
      <img src="mark.svg" alt="F5" width="68" height="64">
      <p class="b-headline">${esc(top)}<br><em>${esc(main)}</em>${esc(tail)}</p>
      <p class="b-deck">${esc(data.intro||p.summary)}</p>
    </header>
    <section class="b-drawing"><h3>${esc(data.mapTitle)}</h3>${frame(p,selected)}</section>
    <section class="b-audience"><h3>이럴 때 사용합니다</h3><ul>${tiles(data.uses)}</ul></section>
    <section class="b-strengths"><h3>핵심 기능</h3><ul>${tiles(data.features)}</ul></section>
    ${checks(p)}
    ${print?'':pqcLinks(p)}
    ${print?'':references(p)}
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
   graphics.style.setProperty('--diagram-scale',scale/100);
   graphics.style.width=scale+'%';
   graphics.style.maxWidth=scale===100?'max(700px, calc((100dvh - 265px) * 2.1))':'none';
   panel.querySelector('[data-zoom="0"]').textContent=scale+'%';
   panel.querySelector('[data-zoom="-1"]').disabled=scale<=75;
   panel.querySelector('[data-zoom="1"]').disabled=scale>=250;
 }
 function setMode(p,i){
   if(!Number.isInteger(i)||!p.brochure.modes[i])return;
   const {html,steps}=visual(p,i,'scene');
   for(const panel of all('dialog[open] .blueprint')){
     panel.classList.remove('has-focus');
     const summary=panel.querySelector('.b-sequence');
     summary.innerHTML=sequence(p,i,steps);
     const slot=panel.querySelector(".fg-slot");if(slot)slot.innerHTML=i===2?fortiGuide():"";
     summary.scrollTop=0;
     const win=panel.querySelector('.map-window');
     win.scrollTop=0;win.scrollLeft=0;
     panel.dataset.modeId=i;
     panel.querySelectorAll('[data-mode]').forEach(b=>b.setAttribute('aria-pressed',b.dataset.mode===String(i)));
     panel.querySelector('.map-graphics').innerHTML=html;
     panel.querySelector('.map-note').innerHTML=note(p,i);
   }
 }
 return {body,openMap,zoom,setMode,visual};
})();

// The model data is shared by the cards, table, deep links and print layout.
function equipment(params='',ids=''){
 const {models,groups,notes,sheet,tenant,date}=hardware;
 const chosenIds=params==='compare'?ids.split(','):[];
 const active=models.filter(m=>chosenIds.includes(m.model)).slice(0,4);
 const chosen=new Set(active.map(m=>m.model));
 const presets=models.find(m=>m.model.toLowerCase()===params.toLowerCase());
 const links=`<a href="${esc(sheet)}" target="_blank" rel="noopener">rSeries 데이터시트 ${icon('outside')}</a><a href="${esc(tenant)}" target="_blank" rel="noopener">F5OS-A 테넌트 기준 ${icon('outside')}</a>`;
 const opener=`<div class="intro hw-intro"><a class="back" href="#explore">${icon('back')} 솔루션 탐색</a><h1>장비 간단 스펙</h1>
  <p>BIG-IP rSeries ${models.length}개 모델의 처리량, 연결 성능과 SSL/TLS 성능을 비교하세요.</p><div class="hw-sources">${links}</div></div>`;
 const metrics=[
   ['트래픽 처리',[
    ['L4 / L7 처리량',m=>m.l4+' / '+m.l7+' Gbps'],
    ['L4 신규 연결/초',m=>m.cps],['L4 동시 연결',m=>m.concurrent],
    ['L4 HTTP 요청/초',m=>m.http],['L7 요청/초',m=>m.rps]]],
   ['SSL/TLS 하드웨어 가속',[
    ['RSA 2K',m=>m.rsa+'K TPS'],['ECDHE · ECDSA P-256',m=>m.ecdsa+'K TPS'],
    ['ECDHE P-256 · RSA 2K',m=>m.p256+'K TPS'],['대용량 암호화',m=>m.bulk+' Gbps']]],
   ['FIPS 140-3 전용 성능',[
    ['RSA 2K',m=>m.fips?m.fips[0]+'K TPS':'—'],
    ['ECDHE · ECDSA P-256',m=>m.fips?m.fips[1]+'K TPS':'—'],
    ['ECDHE P-256 · RSA 2K',m=>m.fips?m.fips[2]+'K TPS':'—']]]
 ];
 const count=m=>m.model==='r2800'?'1 또는 2개':m.tenants+'개';
 const src=m=>`<a class="hw-pdf" target="_blank" rel="noopener" href="${esc(sheet)}#page=${m.page}">사양표 ${m.page}쪽 ${icon('outside')}</a>`;
 const art=m=>`<div class="hw-art"><div class="hw-img hw-img${m.group}" aria-hidden="true"></div></div>`;
 const definitions=`<div class="hw-foot"><b>사양 읽는 법</b><p>처리량은 L4와 L7 순서입니다. 신규 연결은 초당 연결 수(CPS), 동시 연결은 유지할 수 있는 연결 수입니다. K는 천, M은 백만을 뜻합니다.</p>
 <p>F5의 로컬 트래픽 관리 기준 수치입니다. 보안 정책, 트래픽 구성, 테넌트별 자원 배분에 따라 실제 성능이 달라질 수 있습니다. DF 모델의 FIPS 전용 성능은 일반 SSL/TLS 성능과 구분해서 확인하세요.</p><small>자료 기준일 ${date}　·　F5 rSeries Appliance 및 F5OS-A Tenant Management</small></div>`;
 function rows(items){
  return items.map(([k,fn])=>`<tr><th scope="row">${k}</th>${active.map(m=>`<td>${fn(m)}</td>`).join('')}</tr>`).join('');
 }
 function specBlock(m,n){
  const [heading,items]=metrics[n];
  return `<h4>${heading}</h4><dl>${items.map(([k,fn])=>`<div><dt>${k}</dt><dd>${fn(m)}</dd></div>`).join('')}</dl>`;
 }
 const card=m=>`<article class="hw-model" data-model="${m.model}">
 <h3><a href="#hardware/${m.model}">BIG-IP ${m.model}</a></h3>${art(m)}
 <div class="hw-tenants"><span>최대 테넌트</span><b>${count(m)}</b></div>
 ${specBlock(m,0)}${specBlock(m,1)}
 ${m.fips?`<details><summary>FIPS 성능 보기</summary>${specBlock(m,2)}</details>`:''}
 ${notes[m.model]?`<p class="hw-note">${esc(notes[m.model])}</p>`:''}
 <div class="hw-card-action"><label><input type="checkbox" data-add="${m.model}" aria-label="${m.model} 비교 선택"> 비교 선택</label>${src(m)}</div>
 </article>`;
 if(active.length>=2){
  $('page').innerHTML=`<section class="hardware">${opener}
   <div class="hw-actions"><a href="#hardware" id="hw-back" class="btn">${icon('back')} 모델 다시 선택</a>
   <button class="btn" data-action="copy">${icon('link')} 링크 복사</button><button class="btn dark" data-action="print">인쇄 / PDF</button></div>
   <div class="hw-table" role="region" aria-label="선택한 장비 사양 비교" tabindex="0">
   <table style="--qty:${active.length}"><thead><tr><th scope="col">BIG-IP rSeries</th>${active.map(m=>`<th scope="col">${art(m)}${m.model}</th>`).join('')}</tr></thead>
   <tbody>${rows([['최대 테넌트',count]])}${metrics.filter((_,j)=>j<2||active.some(m=>m.fips)).map(([name,list])=>`<tr class="hw-divider"><th colspan="${active.length+1}">${name}</th></tr>${rows(list)}`).join('')}
   ${rows([['F5 데이터시트',src]])}</tbody></table></div>
   ${active.filter(m=>notes[m.model]).map(m=>`<p class="hw-note"><b>${m.model}</b>　${esc(notes[m.model])}</p>`).join('')}
   ${definitions}</section>`;
  $('hw-back').href='#hardware/pick/'+active.map(m=>m.model).join(',');
  return;
 }
 if(params==='pick')models.forEach(m=>{if(ids.split(',').includes(m.model)&&chosen.size<4)chosen.add(m.model)});
 $('page').innerHTML=`<section class="hardware">${opener}
   <div class="hw-panel">
     <div class="hw-controls">
       <input type="search" id="hw-search" placeholder="모델명 검색   예) r10600, DF" aria-label="장비 모델명 검색" maxlength="45">
       <select id="hw-group" aria-label="사용 환경"><option value="">전체 환경</option>${groups.map((n,i)=>`<option value="${i}">${n}</option>`).join('')}</select>
       <button class="btn" id="hw-reset">전체 보기</button><span aria-live="polite" id="hw-count"></span>
       <button class="btn dark" id="hw-go" disabled></button>
     </div>
     <div id="hw-picked" aria-live="polite"></div>
   </div>
   <p id="hw-none" hidden>일치하는 장비가 없습니다. 모델명이나 환경을 변경해 주세요.</p>
   ${groups.map((name,n)=>`<section class="hw-group" data-hw-group="${n}"><h2>${name}<span></span></h2><div class="hw-grid">${models.filter(m=>m.group===n).map(card).join('')}</div></section>`).join('')}
   ${definitions}</section>`;
 const q=$('hw-search'),filter=$('hw-group'),show=$('hw-go');
 function update(){
   const tokens=norm(q.value.trim().replace(/^big[- ]?ip */i,''));
   let count=0;
   for(const block of all('[data-hw-group]')){
     const group=block.dataset.hwGroup;
     let visible=0;
     for(const tile of block.querySelectorAll('[data-model]')){
       const model=tile.dataset.model;
       tile.hidden=(filter.value!==''&&filter.value!==group)||!norm(model).includes(tokens);
       if(!tile.hidden)visible++;
       const box=tile.querySelector('input');
       box.checked=chosen.has(model);
       box.disabled=!box.checked&&chosen.size>=4;
       tile.classList.toggle('selected',box.checked);
     }
     block.hidden=!visible;
     block.querySelector('h2 span').textContent=visible+'개 모델';
     count+=visible;
   }
   $('hw-count').textContent=count+'개 모델';
   $('hw-none').hidden=count>0;
   show.textContent='장비 비교 ('+chosen.size+'/4)';
   show.disabled=chosen.size<2;
   $('hw-picked').innerHTML=[...chosen].map(v=>`<button data-drop="${v}" aria-label="${v} 선택 해제">${v} ×</button>`).join('')+(chosen.size>0?`<button id="hw-clear">선택 초기화</button>`:'');
 }
 function normalURL(){
   if(presets||params==='pick')history.replaceState(null,'','#hardware');
 }
 q.value=presets?.model||'';
 q.oninput=filter.onchange=()=>{normalURL();update()};
 $('hw-reset').onclick=()=>{q.value='';filter.value='';normalURL();update();q.focus()};
 show.onclick=()=>{if(chosen.size>=2)location.hash='hardware/compare/'+[...chosen].join(',')};
 $('hw-picked').onclick=e=>{
  if(e.target.dataset.drop)chosen.delete(e.target.dataset.drop);
  else if(e.target.id==='hw-clear')chosen.clear();
  else return;
  normalURL();update();
 };
 for(const box of all('[data-add]'))box.onchange=()=>{
   if(box.checked&&chosen.size<4)chosen.add(box.dataset.add);
   else chosen.delete(box.dataset.add);
   update();
 };
 update();
}


function bindApiCompare(root) {
  bindSecurityFlows(root);
  const records = [...root.querySelectorAll('[data-area]')];
  root.addEventListener('click', event => {
    const btn=event.target.closest('.vs-choice button');
    if(!btn)return;
    for (const b of btn.parentElement.querySelectorAll('button')) b.setAttribute('aria-pressed',String(btn===b));
    const {vsenv,vsfilter}=btn.dataset;
    if(vsenv)root.querySelectorAll('[data-env]').forEach(a=>a.hidden=a.dataset.env!==vsenv);
    if(vsfilter){
      records.forEach(tr=>tr.hidden=vsfilter!=='all' && tr.dataset.area!==vsfilter);
      root.querySelector('.vs-count').textContent=records.filter(tr=>!tr.hidden).length+'개 항목 표시';
    }
  });
}

function bindSecurityFlows(root) {
  const blue='#1468c9', green='#07836c', red='#c63446', ink='#173955';
  const descriptions=[
    ['BIG-IP WAF','Local Edition','업무 서버','기존 BIG-IP에서 차단','HTTP 메타데이터','iControl REST'],
    ['XC HTTP LB','API Discovery','원본 서버','XC에서 요청 즉시 검증','관찰 데이터','OpenAPI'],
    ['Akamai 엣지','API Security','원본 서버','엣지에서 IP 차단','Native Connector','IP 차단 연동']
  ];
  const plans=[
    [
      [['in','계좌 조회 요청','앱이 기존 BIG-IP 가상 서버로 잔액 조회를 요청합니다.'],['out','정상 전달','BIG-IP WAF가 허용된 요청을 업무 서버로 보냅니다.'],['collect','내부 수집','BIG-IP가 HTTP 메타데이터를 TLS로 전송합니다. Local Edition이 API 목록을 갱신합니다.']],
      [['in','미등록 경로 호출','앱에서 승인 목록에 없는 POST /v1/debug를 호출합니다.'],['out','첫 요청 통과','기존 WAF 정책에서 허용한 경로라 첫 요청이 업무 서버에 도달합니다.'],['collect','Shadow API 확인','Local Edition에서 수집한 경로와 메서드를 확인합니다. 개발팀이 운영에 불필요한 API로 판정합니다.'],['policy','관리자가 차단 적용','보안팀이 Block API를 선택합니다. Local Edition이 iControl REST로 BIG-IP WAF 정책을 변경합니다.'],['stop','후속 호출 차단','BIG-IP WAF가 해당 경로와 메서드의 후속 요청을 차단합니다. 다른 호출자도 영향을 받을 수 있습니다.']]
    ],
    [
      [['in','요청 검사','XC HTTP LB에서 계좌 조회 요청을 승인된 OpenAPI 명세와 비교합니다.'],['out','명세 일치','검증을 통과한 요청을 CE를 거쳐 원본 서버로 전달합니다.'],['collect','API 관찰','HTTP LB에서 활성화한 Discovery가 관찰된 호출을 분석합니다.']],
      [['policy','사전 설정 확인','보안팀이 이 경로의 요청 스키마 검증을 이미 Block으로 설정한 상황입니다.'],['stop','첫 요청 차단','필수 필드가 누락된 이체 요청을 XC HTTP LB에서 거부합니다. CE와 원본 서버까지 도달하지 않습니다.']]
    ],
    [
      [['in','엣지 접수','모바일 앱의 거래 내역 조회 요청이 Akamai 엣지에 도착합니다.'],['out','원본 전달','허용된 요청을 원본 서버로 전달합니다.'],['collect','복사본 분석','Native Connector가 트래픽 복사본을 Akamai API Security로 전달합니다.']],
      [['in','반복 조회','한 IP에서 거래 내역을 반복 조회합니다. 해당 IP는 아직 차단 목록에 없습니다.'],['out','초기 호출 통과','기존 엣지 정책이 허용한 요청은 원본 서버에 도달합니다.'],['collect','이상 행위 탐지','API Security가 Native Connector로 받은 복사본에서 비정상적인 조회 패턴을 탐지합니다.'],['policy','IP 차단 연동','App & API Protector 연동으로 해당 IP의 차단 정책을 엣지에 적용합니다.'],['stop','동일 IP 재시도 차단','정책 반영 후 엣지가 해당 IP의 후속 요청을 차단합니다. 공유 IP의 정상 사용자 영향도 확인해야 합니다.']]
    ]
  ];
  const icon=xcDeviceArt();
  function diagram(i,m){
    const W=m?360:760, x=m?36:71, end=W-x, y=93, mid=i===1?(m?133:270):i===2?(m?155:282):W/2;
    const cx=i===0?mid:i===1?(m?219:404):(m?275:574), cy=247;
    const key='vflow'+i+(m?'m':'d');
    const label=(a,b,t,color=ink,size=14)=>'<text x="'+a+'" y="'+b+'" text-anchor="middle" font-size="'+size+'" font-weight="700" fill="'+color+'">'+t+'</text>';
    const region=(a,b,w,h,title,fill='#edf4fc')=>'<rect x="'+a+'" y="'+b+'" width="'+w+'" height="'+h+'" rx="14" fill="'+fill+'" stroke="#c6d9e6"/>'+label(a+w/2,b+21,title,'#486680',13);
    const node=(a,b,k,name,s=1)=>'<g transform="translate('+a+' '+b+') scale('+s+')">'+icon[k]+'</g>'+label(a,b+40,name,ink,m?12:15);
    const defs=[blue,green,red].map((c,n)=>'<marker id="'+key+n+'" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10Z" fill="'+c+'"/></marker>').join('');
    const path=(id,d,n)=>'<path data-wire="'+id+'" d="'+d+'" fill="none" stroke="'+[blue,green,red][n]+'" stroke-width="2.4" stroke-dasharray="'+['none','7 5','3 5'][n]+'" marker-end="url(#'+key+n+')"/>';
    const [guard,analysis,origin,,tap,rule]=descriptions[i];
    const left=m?75:144, gap=m?29:42;
    let h='<svg class="flow-map '+(m?'narrow':'wide')+'" viewBox="0 0 '+W+' 320" role="img" aria-label="'+guard+'에서 '+origin+'로 전달, '+analysis+'에서 분석, '+guard+'에서 차단"><defs>'+defs+'</defs>';
    if(i===0)h+=region(left,7,W-left-6,305,'고객 데이터센터')+region(mid-(m?81:139),183,m?162:278,126,'','#e1f6f0')+label(mid,303,'내부 분석망','#486680',12);
    if(i===1)h+=region(left,7,(m?184:477)-left,165,'F5 XC · RE')+region(m?191:486,7,m?165:267,165,'고객망')+region(5,185,m?276:481,124,'XC 정책 및 분석','#e1f6f0');
    if(i===2)h+=region(left,7,m?134:275,165,'Akamai Edge','#fff4e5')+region(m?176:414,186,m?179:338,126,'','#e1f6f0')+label(cx,304,'Akamai · 분석 환경','#486680',12);
    h+=path('in','M'+(x+(m?23:32))+' 93H'+(mid-gap),0)+path('out','M'+(mid+gap)+' 93H'+(end-(m?21:30)),0);
    if(i===0){
      h+=path('collect','M'+(mid-19)+' 143V220',1)+path('policy','M'+(mid+19)+' 220V143',2)
        +label(mid-(m?72:105),162,m?'메타데이터':tap,green)+label(mid-(m?63:105),180,'TLS 6514',green,13)
        +label(mid+(m?69:112),162,rule,red,13)+label(mid+(m?69:112),180,'HTTPS 443',red,13);
    }else if(i===1){
      const px=m?65:146;
      h+=path('policy','M'+px+' 227V156H'+(mid-20)+'V140',2)+path('collect','M'+(mid+20)+' 140V156H'+cx+'V221',1)
        +node(px,cy,'ce','OpenAPI · Block',.96)+node(m?225:548,y,'ce','CE',m?.68:1)
        +label(px+40,181,'사전 적용',red,13)+label(cx+(m?28:38),181,'관찰',green,13);
    }else{
      h+=path('collect','M'+(mid+19)+' 141V155H'+cx+'V219',1)+path('policy','M'+(cx-34)+' 247H'+(mid-29)+'V141',2)
        +label(cx+(m?10:16),146,tap,green,13)+label(mid-29,270,'IP 차단 연동',red,13)+label(mid-29,287,'App & API Protector',ink,12);
    }
    h+=node(x,y,'app','모바일 앱',m?.7:1)+node(end,y,'server',origin,m?.78:1)+node(mid,y,['rack','cloud','edge'][i],guard,m?.72:1)+node(cx,cy,'chart',analysis)
      +'<g transform="translate('+mid+' 49)"><rect x="-40" y="-13" width="80" height="21" rx="10" fill="#ffe1e4"/>'+label(0,2,'차단 지점',red,12)+'</g>'
      +'<g data-deny="" visibility="hidden" transform="translate('+(mid-gap)+' 93)"><circle r="13" fill="'+red+'" stroke="white" stroke-width="2"/><path d="M-5 -5L5 5M-5 5L5 -5" stroke="white" stroke-width="3"/></g><g data-dot="" visibility="hidden"><circle r="12" opacity=".2"/><circle r="6" stroke="white" stroke-width="2"/></g></svg>';
    return h;
  }
  root.querySelectorAll('.flow-card').forEach((card,i)=>{
    const get=s=>card.querySelector(s);
    get('.flow-drawing').innerHTML=diagram(i,false)+diagram(i,true);
    const maps=[...card.querySelectorAll('.flow-map')];
    let mode=0, step=0, frame=0, start=0, elapsed=0;
    const pause=get('[data-play]'), timeline=get('.flow-track');
    const reduced=matchMedia('(prefers-reduced-motion: reduce)').matches;
    const plan=()=>plans[i][mode];
    function paint(t){
      const [id]=plan()[step];
      for(const map of maps){
        const wire=map.querySelector('[data-wire="'+(id==='stop'?'in':id)+'"]');
        const dot=map.querySelector('[data-dot]');
        const pos=wire.getPointAtLength(wire.getTotalLength()*t);
        dot.setAttribute('transform','translate('+pos.x+' '+pos.y+')');
        dot.setAttribute('fill',id==='collect'?green:id==='policy'||mode?red:blue);
        dot.setAttribute('visibility',id==='stop'&&t===1?'hidden':'visible');
        map.querySelector('[data-deny]').setAttribute('visibility',id==='stop'&&t===1?'visible':'hidden');
        map.querySelector('[data-wire="out"]').style.opacity=id==='stop'?'.15':'1';
      }
    }
    function display(){
      const [id,title,desc]=plan()[step];
      card.dataset.phase=id;
      get('.flow-note').textContent=desc;
      timeline.querySelectorAll('button').forEach((btn,j)=>btn.setAttribute('aria-current',j===step?'step':'false'));
      paint(1);
    }
    function stop(){
      cancelAnimationFrame(frame);
      frame=0;
      pause.textContent=elapsed?'계속 재생':'다시 재생';
    }
    function tick(now){
      if(!card.isConnected||!card.getClientRects().length){stop();return}
      if(!start)start=now-elapsed;
      elapsed=now-start;
      paint(reduced?1:Math.min(1,elapsed/1650));
      if(elapsed>=3450){
        elapsed=start=0;
        if(step===plan().length-1){stop();return}
        step++;
        display();
        if(!reduced)paint(0);
      }
      frame=requestAnimationFrame(tick);
    }
    function play(){
      root.querySelectorAll('.flow-card [data-play]').forEach(btn=>{if(btn!==pause&&btn.textContent==='일시정지')btn.click()});
      if(!elapsed){step=0;display();if(!reduced)paint(0)}
      start=0;
      pause.textContent='일시정지';
      frame=requestAnimationFrame(tick);
    }
    function select(n,run){
      mode=n;step=elapsed=0;stop();
      card.querySelectorAll('[data-flow-case]').forEach((b,j)=>b.setAttribute('aria-pressed',String(n===j)));
      timeline.innerHTML=plan().map((a,j)=>'<button type="button" data-step="'+j+'">'+(j+1)+' '+a[1]+'</button>').join('');
      display();
      if(run)play();
      else pause.textContent='재생';
    }
    card.addEventListener('click',e=>{
      const b=e.target.closest('button');
      if(!b)return;
      e.stopPropagation();
      if(b===pause){if(frame)stop();else play()}
      if(b.hasAttribute('data-flow-case'))select(+b.dataset.flowCase,true);
      if(b.hasAttribute('data-step')){
        elapsed=0;stop();step=+b.dataset.step;display();
        if(step<plan().length-1){elapsed=1700;pause.textContent='계속 재생'}
      }
    });
    select(0,false);
  });
}
function bindApiIntro(root) {
  const one = sel => root.querySelector(sel);
  const places = { changwon:['창원',18], seoul:['서울',15], busan:['부산',20] };
  const replies = {
    '200':['OK','{"city":"changwon","temperature":18}','요청이 성공했습니다. 앱은 본문에서 기온을 꺼내 화면에 표시합니다.'],
    '400':['Bad Request','{"error":"city_required"}','이 예시에서는 도시 이름이 빠졌습니다. 요청 조건을 확인합니다.'],
    '401':['Unauthorized','{"error":"authentication_required"}','인증 정보가 없거나 유효하지 않습니다. 로그인이나 키 설정을 확인합니다.'],
    '403':['Forbidden','{"error":"access_denied"}','이 예시에서는 로그인했지만 접근 권한이 없습니다. 필요한 권한과 허용 범위를 확인합니다.'],
    '404':['Not Found','{"error":"not_found"}','요청한 자원을 찾을 수 없습니다. 주소, 버전과 대상 ID를 확인합니다.'],
    '429':['Too Many Requests','{"error":"rate_limited"}','짧은 시간에 요청이 너무 많았습니다. 이 응답은 Retry-After에서 30초 뒤 재시도를 안내합니다.'],
    '500':['Internal Server Error','{"error":"server_error"}','서버에서 처리 중 오류가 발생했습니다. 발생 시각과 요청 ID를 남기고 처리 여부를 확인합니다.']
  };
  function showStatus(code) {
    const [reason,body,tip] = replies[code];
    one('[data-response]').textContent = 'HTTP/1.1 '+code+' '+reason+'\nContent-Type: application/json\n'+(code==='429'?'Retry-After: 30\n':'')+'\n'+body;
    one('[data-reason]').textContent = tip;
  }
  showStatus('200');
  root.addEventListener('click',e=>{
    const b=e.target.closest('.ai-choices button');
    if(!b)return;
    for(const choice of b.parentNode.querySelectorAll('button'))choice.setAttribute('aria-pressed',String(choice===b));
    const {city,req,status,answer}=b.dataset;
    if(city){
      const [name,temperature]=places[city];
      one('[data-url]').textContent='GET /weather?city='+city;
      one('[data-json]').textContent=JSON.stringify({city,temperature});
      one('[data-temp]').textContent=name+' '+temperature+'°C';
    }
    if(req)root.querySelectorAll('[data-http]').forEach(el=>el.hidden=el.dataset.http!==req);
    if(status)showStatus(status);
    if(answer)one('[data-feedback]').textContent=answer==='deny'?'맞습니다. 업무 서버는 조회 권한이 없으므로 잔액을 반환하지 않아야 합니다. 이 예시에서는 403을 사용합니다.':'명세에 맞아도 고객의 권한은 별도입니다. 계좌 소유 관계나 위임 권한을 확인하고, 권한이 없으면 조회를 거부합니다.';
  });
}

// The guide is part of the existing public bundle. Only mount it when requested.
function edgeGuide(chapter, part, ow = false, ops = false, guide = '') {
  const intro = guide === 'api-intro';
  const versus = guide === 'api-compare';
  const root = $('page');
  const oob = !guide && !ops && !ow && chapter === 'ce-oob';
  const lab = oob || (!guide && !ops && !ow && chapter === 'ce-discovery');
  const active = lab ? part : chapter;
  const base = guide ? "#" + guide : ops ? "#api-ops" : ow ? "#owasp" : lab ? '#re-ce/' + chapter : '#re-ce';
  const template = guide ? guide + "-template" : ops ? "ops-template" : ow ? "owasp-template" : lab ? chapter + '-template' : 'edge-template';
  const current = root.querySelector('.eg-guide');
  if (!current || current.dataset.source !== template) {
    root.textContent = '';
    root.append($(template).content.cloneNode(true));
    root.querySelector('.eg-guide').dataset.source = template;
    if (template === 'edge-template') edgeWalkthrough(root);
    if (intro) bindApiIntro(root);
    if (versus) bindApiCompare(root);
    if (ops) {
      const files = JSON.parse($('ops-files').textContent);
      root.querySelectorAll('.fo-files a[download]').forEach(a => {
        const name = a.getAttribute('href');
        const type = name.endsWith('.xlsx') ? 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' : 'application/json';
        a.download = name;
        a.href = 'data:' + type + ';base64,' + files[name];
      });
      const driftDemo = root.querySelector('.dr-demo');
      driftDemo.addEventListener('click', event => {
        const button = event.target.closest('[data-drift]');
        if (!button) return;
        driftDemo.querySelectorAll('[data-drift]').forEach(b => b.setAttribute('aria-pressed',String(b===button)));
        driftDemo.querySelectorAll('[data-stage]').forEach(p => p.hidden = p.dataset.stage !== button.dataset.drift);
      });
      const demo = root.querySelector('.op-demo');
      demo.addEventListener('click', event => {
        const button = event.target.closest('[data-op]');
        if (!button) return;
        demo.querySelectorAll('[data-op]').forEach(b => b.setAttribute('aria-pressed', String(b === button)));
        demo.querySelectorAll('[data-example]').forEach(panel => panel.hidden = panel.dataset.example !== button.dataset.op);
      });
    }
    if (lab) {
      bindCeLab(root, oob ? 'ob' : 'cd');
      if (oob) bindOobCalculator(root);
    }
    root.querySelectorAll('i[data-icon]').forEach(i => i.outerHTML = icon(i.dataset.icon));
    root.querySelector('.eg-guide').addEventListener('click', edgeCode);
    root.querySelector('.eg-select select').onchange = e => { location.hash = e.target.value };
  }
  const sections = Array.from(root.querySelectorAll('[data-chapter]'));
  const selected = Math.max(0, sections.findIndex(el => el.dataset.chapter === active));
  const url = i => base + (i ? '/' + sections[i].dataset.chapter : '');
  const name = i => esc(sections[i].dataset.label);
  const groups = versus ? {0:"제품 선택",3:"탐지와 제안",5:"검증과 출처"} : intro ? {0:"기초 개념",3:"실습과 보안"} : ops ? {"0":"운영 개요","2":"보호 구성","4":"API Discovery","7":"Inventory 관리","10":"위험 분석","11":"개발팀 협업","13":"OpenAPI 관리","14":"다계층 보호","15":"정책 적용","18":"API Drift","21":"DevSecOps","22":"정기 운영","24":"금융권 실습","25":"운영 산출물"} : ow ? {0:'OWASP 2023',2:'위험별 사례',12:'비교와 실무 적용'} : oob ? {0:'배치와 지원 범위',3:'수집 준비',5:'구축과 운영',9:'검증과 도입'} : lab ? {0:'구성 이해',3:'구축과 데이터 보호',7:'실습과 검증',10:'운영'} : {0:'구성 선택',4:'구축 순서',7:'검증과 운영'};
  const menu = root.querySelector('.eg-index');
  const select = root.querySelector('.eg-select select');
  if (!menu.children.length) {
    if (!guide && !lab && !ow && !ops) {
      menu.insertAdjacentHTML('beforeend','<a class="cd-index-link" href="#re-ce/ce-discovery">'+icon('shield')+' CE 단독 API Discovery<br>구축 가이드</a>');
      select.add(new Option('CE 단독 API Discovery 구축 가이드','#re-ce/ce-discovery'));
      menu.insertAdjacentHTML('beforeend','<a class="ob-index-link" href="#re-ce/ce-oob">'+icon('layers')+'<div>CE Out-of-Band<br>API Discovery 구축 가이드<br><em class="ob-ea">Early Access</em></div></a>');
      select.add(new Option('CE Out-of-Band API Discovery 구축 가이드 · Early Access','#re-ce/ce-oob'));
    }
    if (!ops) {
      menu.insertAdjacentHTML('beforeend','<a href="#api-ops">'+icon('layers')+' API 운영 가이드</a>');
      select.add(new Option('API 운영 가이드','#api-ops'));
    }
    if (!ow && !ops) {
      menu.insertAdjacentHTML('beforeend','<a href="#owasp">'+icon('shield')+' OWASP API Top 10</a>');
      select.add(new Option('OWASP API Top 10','#owasp'));
    }
    sections.forEach((section, i) => {
      const num = String(i + 1).padStart(2, '0');
      if (groups[i]) menu.insertAdjacentHTML('beforeend','<strong>'+groups[i]+'</strong>');
      menu.insertAdjacentHTML('beforeend',`<a href="${url(i)}"><span>${num}</span>${name(i)}</a>`);
      select.add(new Option(num + '　' + section.dataset.label, url(i)));
    });
  }
  select.value = url(selected);
  sections.forEach((s, i) => s.classList.toggle('eg-current', i === selected));
  root.querySelector('.eg-tabs').hidden = !!guide || ops || ow || (!lab && selected > 3);
  root.querySelectorAll('.eg-index a, .eg-tabs a').forEach(a => {
    if (a.getAttribute('href') === url(selected)) a.setAttribute('aria-current','page');
    else a.removeAttribute('aria-current');
  });
  const next = (selected + 1) % sections.length;
  root.querySelector('.eg-pager').innerHTML =
    (selected ? `<a href="${url(selected-1)}">${icon('back')} ${name(selected-1)}</a>` : '') +
    `<a href="${url(next)}">${name(next)} ${icon('arrow')}</a>`;
  document.title = name(selected) + ' | ' + root.querySelector('.eg-top h1').textContent + (oob ? ' · Early Access' : '') + ' | F5 Solution Hub';
  sections[selected].querySelector('h2').focus({preventScroll:true});
}
async function edgeCode(event) {
  const button = event.target.closest('[data-eg-copy], [data-eg-download]');
  if (!button) return;
  const block = button.closest('.eg-code').querySelector('code');
  if (button.hasAttribute('data-eg-download')) {
    const link = document.createElement('a');
    const filename = button.dataset.egDownload || 'stock.yaml';
    const csv = filename.endsWith('.csv');
    const type = csv ? 'text/csv' : filename.endsWith('.ps1') ? 'text/plain' : 'application/yaml';
    link.href = URL.createObjectURL(new Blob([csv ? '\uFEFF' + block.textContent.replace(/\n/g,'\r\n') + '\r\n' : block.textContent + '\n'], {type:type+';charset=utf-8'}));
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
    return;
  }
  try {
    await navigator.clipboard.writeText(block.textContent);
    notify('코드를 복사했습니다.');
  } catch {
    const range = document.createRange();
    range.selectNodeContents(block);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    notify('선택한 코드를 복사하세요.');
  }
}

function bindCeLab(root, prefix) {
  const map = root.querySelector('.' + prefix + '-map');
  const path = 'data-' + prefix + '-path';
  const desc = 'data-' + prefix + '-desc';
  const buttons = map.querySelectorAll('[' + path + ']');
  const descriptions = map.querySelectorAll('[' + desc + ']');
  buttons.forEach(button => {
    button.addEventListener('click', () => {
      const selected = button.getAttribute(path);
      map.dataset.state = selected;
      buttons.forEach(b => b.setAttribute('aria-pressed', String(b === button)));
      descriptions.forEach(p => p.hidden = p.getAttribute(desc) !== selected);
    });
  });
  const list = root.querySelector('.cd-checks');
  const boxes = Array.from(list.querySelectorAll('input'));
  const count = () => {
    list.querySelector('output').textContent = boxes.filter(b => b.checked).length + ' / ' + boxes.length;
  };
  list.addEventListener('change', count);
  list.querySelector('[data-cd-reset]').onclick = () => {
    boxes.forEach(b => b.checked = false);
    count();
  };
  count();
}

function bindOobCalculator(root) {
  const box = root.querySelector('.ob-calc');
  const fields = Array.from(box.querySelectorAll('input[data-ob-field]'));
  const results = box.querySelectorAll('[data-ob-result]');
  const format = new Intl.NumberFormat('ko-KR',{maximumFractionDigits:4});
  const update = () => {
    const valid = fields.every(f => f.validity.valid);
    box.querySelector('.ob-err').hidden = valid;
    if (!valid) {
      results.forEach(el => el.textContent = '—');
      return;
    }
    const values = {};
    fields.forEach(f => values[f.dataset.obField] = f.valueAsNumber);
    // Decimal units. An average transaction includes one request and one response.
    const mb = values.tps * (values.req + values.rsp) * values.rate / 100000;
    const stats = {mb:[mb,'MB/s'], mbps:[mb*8,'Mbps'], gb:[mb*3.6,'GB'], tb:[mb*0.0864,'TB']};
    results.forEach(el => {
      const [v,unit] = stats[el.dataset.obResult];
      el.textContent = (v>0 && v<0.0001 ? '<0.0001' : format.format(v)) + ' ' + unit;
    });
  };
  box.addEventListener('input', update);
  box.querySelector('[data-ob-reset]').onclick = () => {
    fields.forEach(f => f.value = f.defaultValue);
    update();
  };
  update();
}

function xcDeviceArt(){
  return {
    app:'<rect x="-25" y="-21" width="42" height="33" rx="4" fill="#264863"/><rect x="-21" y="-17" width="34" height="24" rx="1" fill="#d6edff"/><path d="M-30 12H22L17 17H-25Z" fill="#799bb8"/><path d="M-16 -11H6M-16 -5H-4M-16 1H2" stroke="#2786ce" stroke-width="3"/><rect x="7" y="-9" width="19" height="32" rx="4" fill="#153755"/><rect x="10" y="-5" width="13" height="21" fill="#5fcecf"/><circle cx="16" cy="19" r="1.4" fill="white"/>',
    server:[-21,-6,9].map(y=>'<g transform="translate(0 '+y+')"><rect x="-23" width="46" height="13" rx="3" fill="#294d69"/><path d="M-17 6H1" stroke="#a4bfd7" stroke-width="3"/><circle cx="15" cy="6" r="2.5" fill="#52eed6"/></g>').join(''),
    rack:'<path d="M-37 -12L-25 -24H25L37 -12Z" fill="#8399ac"/><rect x="-37" y="-12" width="74" height="31" rx="4" fill="#172e44"/><image href="mark.svg" x="-33" y="-6" width="20" height="20"/>'+Array.from({length:10},(_,i)=>'<rect x="'+(-8+i%5*8)+'" y="'+(-5+Math.floor(i/5)*10)+'" width="6" height="7" fill="#8aaac2" stroke="#0f2536"/><circle cx="'+(-5+i%5*8)+'" cy="'+(-4+Math.floor(i/5)*10)+'" r="1" fill="#81ffbc"/>').join(''),
    chart:'<rect x="-28" y="-21" width="56" height="37" rx="5" fill="#105f64"/><rect x="-24" y="-17" width="48" height="29" rx="2" fill="#dcfff6"/><path d="M-18 4L-10 -5L-2 0L8 -11L18 -6" stroke="#07836c" stroke-width="3" fill="none"/><path d="M0 14V21M-13 22H13" stroke="#105f64" stroke-width="4"/>',
    cloud:'<path d="M-21 14A14 14 0 0 1-22 -14A22 22 0 0 1 19 -13A14 14 0 1 1 22 14Z" fill="#2987ce"/><path d="M0 -14L16 -8Q16 13 0 23Q-16 13 -16 -8Z" fill="#103f67" stroke="white" stroke-width="2"/><path d="M-8 2L-2 8L9 -4" fill="none" stroke="#6fffd9" stroke-width="3"/>',
    edge:'<circle r="23" fill="#0878bc"/><g fill="none" stroke="#b8e8ff" stroke-width="2"><ellipse rx="11" ry="23"/><path d="M-23 0H23M-20 -11H20M-20 11H20"/></g><path d="M5 1L18 -4L31 1Q31 19 18 24Q5 19 5 1" fill="#fb9927" stroke="white" stroke-width="2"/>',
    ce:'<rect x="-21" y="-17" width="42" height="34" rx="9" fill="#224d78"/><path d="M-12 -6H11L5 -12M12 6H-11L-5 12" fill="none" stroke="#fff" stroke-width="3"/>'
  };
}
function edgeWalkthrough(root) {
  const icons = {...xcDeviceArt(),
    fw:'<rect x="-27" y="-20" width="54" height="40" fill="#b45535" rx="5"/><path d="M-27 -7H27M-27 7H27M-12 -20V-7M12 -20V-7M0 -7V7M-12 7V20M12 7V20" stroke="#ffe0bf" stroke-width="3"/>',
    box:'<path d="M0 -26L28 -12V14L0 28L-28 14V-12Z" fill="#0c8278"/><path d="M0 28V2L28 -12V14Z" fill="#075659"/><path d="M-28 -12L0 2L28 -12L0 -26Z" fill="#53c6b7"/><path d="M-20 1L-7 7M-20 7L-7 13" stroke="#d9fff6" stroke-width="3"/>'
  };
  const names=['RE 단독','CE 단독','RE + CE'];
  const headlines=['RE가 공인 원본으로 연결','고객망의 CE가 직접 검사','RE에서 검사하고 CE로 전달'];
  const publicIp=['RE 공용 VIP','203.0.113.10','RE 공용 VIP'];
  const modes=['re','ce','hybrid'];
  const blue='#1564ba',teal='#047969',purple='#6849b4',red='#bf2f41';
  function topology(i,uid,small){
    const w=small?400:700, l=small?64:93,c=w/2,r=w-l,a=91,b=268;
    const id=uid+(small?'n':'w');
    const text=(x,y,t,size=15,color='#193953')=>'<text text-anchor="middle" x="'+x+'" y="'+y+'" fill="'+color+'" font-size="'+size+'" font-weight="700">'+t+'</text>';
    const zone=(x,y,width,h,title,local)=>'<rect x="'+x+'" y="'+y+'" width="'+width+'" height="'+h+'" rx="17" fill="'+(local?'#eaf8f4':'#edf4ff')+'" stroke="'+(local?'#a7dacf':'#bad3f8')+'"/>'+text(x+width/2,y+22,title,14,local?teal:blue);
    const node=(x,y,pic,t,sub,guard=false)=>'<g transform="translate('+x+' '+y+')">'+(guard?'<circle r="37" fill="white" stroke="#ce4054" stroke-width="2.5"/>':'')+'<g transform="scale('+(small?.83:1)+')">'+icons[pic]+'</g>'+(guard?'<circle cx="26" cy="-23" r="13" fill="#c22f46"/><path d="M26 -31L33 -28V-23Q33 -18 26 -14Q19 -18 19 -23V-28Z" fill="white"/>':'')+'</g>'+text(x,y+55,t,small?15:17)+text(x,y+74,sub,small?13:14,'#49647a');
    let svg='<svg class="ew-'+(small?'n':'w')+'" viewBox="0 0 '+w+' 358" role="img" aria-label="'+names[i]+' · '+headlines[i]+'"><defs>'+[blue,teal,purple].map((color,j)=>'<marker id="'+id+j+'" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto"><path d="M0 0L7 3.5L0 7Z" fill="'+color+'"/></marker>').join('')+'</defs>';
    const wire=(key,d,x,y,t,kind=0)=>{
      const color=[blue,teal,purple][kind];
      return (kind===2?'<path d="'+d+'" stroke="#ddcff7" stroke-width="18" stroke-linecap="round" fill="none"/>':'')+'<path data-ew-path="'+key+'" d="'+d+'" stroke="'+color+'" stroke-width="2.6" fill="none" stroke-dasharray="'+(kind===1?'6 5':'none')+'" marker-end="url(#'+id+kind+')"/>'+text(x,y,t,small?13:14,color)
    };
    const split=(l+c)/2, cross=(r+c)/2;
    const cloud=()=>node(c,a,'cloud','RE 공용 VIP','TLS 종료 · 검사',true);
    const server=node(r,b,'server','API 서버','172.16.135.101');
    const learn=(x,y)=>node(x,y,'chart','XC 학습','API Discovery');
    svg+=text(l,30,'인터넷',14,'#50657b')+node(l,a,'app','외부 고객','재고 조회');
    if(i===0){
      svg+=zone(split,7,w-split-5,169,'F5 클라우드')+zone(5,187,w-10,166,'',true)
        +wire('first','M'+(l+33)+' 91H'+(c-40),split,69,'HTTPS')
        +wire('learn','M'+(c+40)+' 91H'+(r-32),cross,69,'표본',1)
        +wire('next','M'+c+' 171V240',c-47,230,'원본 HTTPS')
        +wire('last','M'+(c+31)+' 268H'+(r-29),cross,250,'DNAT')
        +cloud()+learn(r,a)+node(c,b,'fw','원본 방화벽','203.0.113.20')+server
        +text(l,213,'고객 데이터센터',13,teal)+text(l,283,'공인 원본',15,teal)+text(l,305,'RE만 허용',13);
    }else if(i===1){
      svg+=zone(split,7,w-split-5,169,'F5 클라우드')+zone(5,187,w-10,166,'',true)
        +wire('first','M'+l+' 171V241',l+37,216,'HTTPS')
        +wire('next','M'+(l+30)+' 268H'+(c-40),split,248,'DNAT')
        +wire('last','M'+(c+40)+' 268H'+(r-29),cross,248,'HTTPS')
        +wire('learn','M'+c+' 227V171',c+43,185,'학습 표본',1)
        +node(l,b,'fw','방화벽','203.0.113.10')+node(c,b,'box','CE 사설 VIP','10.10.10.100',true)+server+learn(c,a)
        +text(r,213,'고객 데이터센터',13,teal)+text(r,87,'서비스 요청',14,teal)+text(r,108,'RE 미경유',14,teal);
    }else{
      svg+=zone(split,7,c-l,346,'F5 XC')+zone(cross+4,7,w-cross-9,346,'고객망',true)
        +wire('first','M'+(l+33)+' 91H'+(c-40),split,69,'HTTPS')
        +wire('next','M'+(c+40)+' 91H'+(r-34),cross,59,'암호화 터널',2)
        +wire('last','M'+r+' 171V240',r,211,'',0)
        +wire('learn','M'+c+' 171V240',c-32,208,'표본',1)
        +cloud()+node(r,a,'box','CE','사설망 연결')+learn(c,b)+server+text(r-33,208,'TLS',13,blue)
        +text(l,260,'원본 공개',14,purple)+text(l,281,'불필요',14,purple);
    }

    return svg+'<g data-ew-stop="" visibility="hidden" transform="translate('+(c-40)+' '+(i===1?b:a)+')"><circle r="14" fill="'+red+'" stroke="white" stroke-width="2"/><path d="M-6 -6L6 6M-6 6L6 -6" stroke="white" stroke-width="3"/></g><g data-ew-dot="" visibility="hidden"><circle r="14" opacity=".2"/><circle r="7" stroke="white" stroke-width="2"/></g></svg>';
  }
  const normal=[
    [['first','RE 접속','고객이 서비스 DNS를 통해 RE 공용 VIP로 접속합니다. RE가 TLS를 종료하고 재고 조회 요청을 검사합니다.'],['next','원본 연결','RE가 서비스 VIP와 다른 공인 주소 203.0.113.20으로 별도 HTTPS 연결을 맺습니다.'],['last','DNAT','원본 방화벽이 목적지를 172.16.135.101로 변환합니다.']],
    [['first','고객사 접속','고객은 기존 공인 IP 203.0.113.10으로 접속합니다. 이 예시에서 방화벽은 TLS를 종료하지 않습니다.'],['next','CE 검사','방화벽이 목적지를 CE 사설 VIP 10.10.10.100으로 변환합니다. CE가 TLS를 종료하고 요청을 검사합니다.'],['last','사설 원본','CE가 내부 서버 172.16.135.101로 별도 HTTPS 연결을 맺습니다. 서비스 요청은 RE를 지나지 않습니다.']],
    [['first','RE 검사','고객의 HTTPS 요청을 RE 공용 VIP에서 받아 TLS를 종료하고 검사합니다.'],['next','터널 전달','RE가 CE에서 미리 연결해 둔 암호화 터널로 요청을 전달합니다. 원본용 공인 주소나 인바운드 DNAT는 필요하지 않습니다.'],['last','CE 전달','CE가 사설 서버 172.16.135.101에 연결합니다. 이 구성에서 CE에 두 번째 서비스 VIP를 만들 필요가 없습니다.']]
  ];
  const reduced=matchMedia('(prefers-reduced-motion: reduce)').matches;
  const overview=root.querySelector('.eg-overview .eg-choices');
  if(!overview)return;
  [overview,...modes.map(k=>root.querySelector('[data-chapter="'+k+'"] .eg-drawing'))].forEach((anchor,n)=>{
    const main=n===0, box=document.createElement('div');
    box.className='ew-demo';
    anchor.before(box);
    anchor.classList.add(main?'ew-links':'ew-original');
    let i=Math.max(0,n-1), attack=false,frame=0,step=0,start=0,ms=0,steps=[],maps=[];
    const get=s=>box.querySelector(s);
    function paint(t){
      const [key]=steps[step],deny=key==='deny';
      for(const map of maps){
        const sel=deny?(i===1?'next':'first'):key;
        const path=map.querySelector('[data-ew-path="'+sel+'"]');
        const p=path.getPointAtLength(path.getTotalLength()*t);
        const dot=map.querySelector('[data-ew-dot]');
        dot.setAttribute('transform','translate('+p.x+' '+p.y+')');
        dot.setAttribute('fill',attack?red:key==='learn'?teal:blue);
        dot.setAttribute('visibility',deny&&t===1?'hidden':'visible');
        map.querySelector('[data-ew-stop]').setAttribute('visibility',deny&&t===1?'visible':'hidden');
        for(const line of map.querySelectorAll('[data-ew-path]'))line.style.opacity=deny&&line!==path&&line.dataset.ewPath!=='first'?'.18':'1';
      }
    }
    function show(t=1){
      get('.ew-caption').textContent=steps[step][2];
      box.dataset.ewState=steps[step][0];
      box.querySelectorAll('[data-ew-step]').forEach((b,j)=>b.setAttribute('aria-current',j===step?'step':'false'));
      paint(t);
    }
    function pause(){
      cancelAnimationFrame(frame);frame=0;
      get('[data-ew-play]').textContent=ms?'계속 재생':'다시 재생';
    }
    function tick(now){
      if(!box.isConnected||!box.getClientRects().length){pause();return}
      if(!start)start=now-ms;
      ms=now-start;
      paint(reduced?1:Math.min(1,ms/1700));
      if(ms>=3600){
        start=ms=0;
        if(step===steps.length-1){pause();return}
        step++;show(reduced?1:0);
      }
      frame=requestAnimationFrame(tick);
    }
    function play(){
      if(!ms){step=0;show(reduced?1:0)}
      start=0;get('[data-ew-play]').textContent='일시정지';
      frame=requestAnimationFrame(tick);
    }
    function draw(run=false){
      cancelAnimationFrame(frame);frame=step=ms=0;
      const edge=i===1?'CE':'RE';
      steps=attack?[...(i===1?[normal[1][0]]:[]),['deny',edge+' 차단',edge+' HTTP LB가 필수 sku가 빠진 요청을 차단합니다. 원본 서버에는 전달되지 않습니다.']]:[...normal[i],['learn','API 학습','서버 응답은 역순으로 돌아갑니다. '+edge+' HTTP LB에서 수집한 요청·응답 표본으로 XC가 API를 학습합니다. 초록색 선은 논리적인 데이터 흐름입니다.']];
      const btn=(attr,t,on)=>'<button type="button" '+attr+(on===undefined?'':' aria-pressed="'+on+'"')+'>'+t+'</button>';
      box.innerHTML=(main?'<div class="ew-switch">'+names.map((t,j)=>btn('data-ew-case="'+j+'"',t,j===i)).join('')+'</div>':'')+
        '<div class="ew-deck"><div class="ew-title"><img src="mark.svg" alt="F5" width="34" height="34"><strong>'+headlines[i]+'</strong></div>'+
        '<div class="ew-actions">'+btn('data-ew-scenario="normal"','정상 요청',!attack)+btn('data-ew-scenario="attack"','공격 발생',attack)+btn('data-ew-play','재생')+'</div>'+
        topology(i,'ew'+n,false)+topology(i,'ew'+n,true)+
        '<div class="ew-key"><span>요청</span><span>학습 표본</span><span>검사·차단 위치</span></div>'+
        '<div class="ew-data"><div>접속 주소<b>'+publicIp[i]+'</b></div><div>검사·수집<b>'+edge+' HTTP LB</b></div><div>원본 연결<b>'+(i===0?'RE':'CE')+'</b></div></div>'+
        '<div class="ew-steps">'+steps.map((s,j)=>btn('data-ew-step="'+j+'"',(j+1)+' '+s[1])).join('')+'</div>'+
        '<div class="ew-caption" aria-live="polite"></div><div class="ew-foot">'+(attack?'공격 예시 · GET /api/stock 의 필수 쿼리 누락. OpenAPI 요청 검증을 미리 Block으로 설정한 경우입니다. Discovery만 켜면 차단되지 않습니다.':'정상 예시 · GET /api/stock?sku=105 · 단계 번호를 누르면 해당 위치에서 멈춥니다.')+'</div></div>';
      maps=[...box.querySelectorAll('svg')];show();
      if(run)play();
    }
    box.addEventListener('click',e=>{
      const btn=e.target.closest('button');if(!btn)return;
      e.stopPropagation();
      const d=btn.dataset;
      if(d.ewCase!==undefined){i=+d.ewCase;draw();get('[data-ew-case="'+i+'"]').focus({preventScroll:true})}
      else if(d.ewScenario){attack=d.ewScenario==='attack';draw(true);get('[data-ew-scenario="'+d.ewScenario+'"]').focus({preventScroll:true})}
      else if(d.ewPlay!==undefined){if(frame)pause();else play()}
      else if(d.ewStep!==undefined){step=+d.ewStep;ms=step===steps.length-1?0:1900;pause();show()}
    });
    draw();
  });
}

function hubCertWorker(){
var HubX509=(()=>{var Zf=Object.create;var qn=Object.defineProperty;var Yf=Object.getOwnPropertyDescriptor;var Qf=Object.getOwnPropertyNames;var ed=Object.getPrototypeOf,td=Object.prototype.hasOwnProperty;var rd=(e,t)=>()=>{try{return t||e((t={exports:{}}).exports,t),t.exports}catch(r){throw t=0,r}},Ve=(e,t)=>{for(var r in t)qn(e,r,{get:t[r],enumerable:!0})},gc=(e,t,r,i)=>{if(t&&typeof t=="object"||typeof t=="function")for(let n of Qf(t))!td.call(e,n)&&n!==r&&qn(e,n,{get:()=>t[n],enumerable:!(i=Yf(t,n))||i.enumerable});return e};var id=(e,t,r)=>(r=e!=null?Zf(ed(e)):{},gc(t||!e||!e.__esModule?qn(r,"default",{value:e,enumerable:!0}):r,e)),nd=e=>gc(qn({},"__esModule",{value:!0}),e);var vc=rd(()=>{var yc;(function(e){(function(t){var r=typeof globalThis=="object"?globalThis:typeof global=="object"?global:typeof self=="object"?self:typeof this=="object"?this:s(),i=n(e);typeof r.Reflect<"u"&&(i=n(r.Reflect,i)),t(i,r),typeof r.Reflect>"u"&&(r.Reflect=e);function n(o,a){return function(c,l){Object.defineProperty(o,c,{configurable:!0,writable:!0,value:l}),a&&a(c,l)}}function s(){throw new ReferenceError("globalThis could not be found. Please polyfill globalThis before loading this module.")}})(function(t,r){var i=typeof Symbol=="function",n=i&&typeof Symbol.toPrimitive<"u"?Symbol.toPrimitive:Mi("Symbol.toPrimitive not found."),s=i&&typeof Symbol.iterator<"u"?Symbol.iterator:Mi("Symbol.iterator not found."),o=Object.getPrototypeOf(Function),a=typeof Map=="function"&&typeof Map.prototype.entries=="function"?Map:Mi("A valid Map constructor could not be found."),c=typeof Set=="function"&&typeof Set.prototype.entries=="function"?Set:Mi("A valid Set constructor could not be found."),l=typeof WeakMap=="function"?WeakMap:Mi("A valid WeakMap constructor could not be found."),f=i?Symbol.for("@reflect-metadata:registry"):void 0,g=qf(),I=Ff(g);function W(h,m,y,S){if(N(y)){if(!cc(h))throw new TypeError;if(!uc(m))throw new TypeError;return Li(h,m)}else{if(!cc(h))throw new TypeError;if(!se(m))throw new TypeError;if(!se(S)&&!N(S)&&!Or(S))throw new TypeError;return Or(S)&&(S=void 0),y=st(y),Qt(h,m,y,S)}}t("decorate",W);function Zt(h,m){function y(S,k){if(!se(S))throw new TypeError;if(!N(k)&&!Kf(k))throw new TypeError;Y(h,m,S,k)}return y}t("metadata",Zt);function $n(h,m,y,S){if(!se(y))throw new TypeError;return N(S)||(S=st(S)),Y(h,m,y,S)}t("defineMetadata",$n);function Br(h,m,y){if(!se(m))throw new TypeError;return N(y)||(y=st(y)),Vi(h,m,y)}t("hasMetadata",Br);function ji(h,m,y){if(!se(m))throw new TypeError;return N(y)||(y=st(y)),Nr(h,m,y)}t("hasOwnMetadata",ji);function kr(h,m,y){if(!se(m))throw new TypeError;return N(y)||(y=st(y)),x(h,m,y)}t("getMetadata",kr);function Wn(h,m,y){if(!se(m))throw new TypeError;return N(y)||(y=st(y)),L(h,m,y)}t("getOwnMetadata",Wn);function Kn(h,m){if(!se(h))throw new TypeError;return N(m)||(m=st(m)),F(h,m)}t("getMetadataKeys",Kn);function Zs(h,m){if(!se(h))throw new TypeError;return N(m)||(m=st(m)),xe(h,m)}t("getOwnMetadataKeys",Zs);function Yt(h,m,y){if(!se(m))throw new TypeError;N(y)||(y=st(y));var S=Hi(m,y,!1);return N(S)?!1:S.OrdinaryDeleteMetadata(h,m,y)}t("deleteMetadata",Yt);function Li(h,m){for(var y=h.length-1;y>=0;--y){var S=h[y],k=S(m);if(!N(k)&&!Or(k)){if(!uc(k))throw new TypeError;m=k}}return m}function Qt(h,m,y,S){for(var k=h.length-1;k>=0;--k){var de=h[k],pe=de(m,y,S);if(!N(pe)&&!Or(pe)){if(!se(pe))throw new TypeError;S=pe}}return S}function Vi(h,m,y){var S=Nr(h,m,y);if(S)return!0;var k=Ys(m);return Or(k)?!1:Vi(h,k,y)}function Nr(h,m,y){var S=Hi(m,y,!1);return N(S)?!1:ac(S.OrdinaryHasOwnMetadata(h,m,y))}function x(h,m,y){var S=Nr(h,m,y);if(S)return L(h,m,y);var k=Ys(m);if(!Or(k))return x(h,k,y)}function L(h,m,y){var S=Hi(m,y,!1);if(!N(S))return S.OrdinaryGetOwnMetadata(h,m,y)}function Y(h,m,y,S){var k=Hi(y,S,!0);k.OrdinaryDefineOwnMetadata(h,m,y,S)}function F(h,m){var y=xe(h,m),S=Ys(h);if(S===null)return y;var k=F(S,m);if(k.length<=0)return y;if(y.length<=0)return k;for(var de=new c,pe=[],ot=0,je=y;ot<je.length;ot++){var H=je[ot],U=de.has(H);U||(de.add(H),pe.push(H))}for(var B=0,j=k;B<j.length;B++){var H=j[B],U=de.has(H);U||(de.add(H),pe.push(H))}return pe}function xe(h,m){var y=Hi(h,m,!1);return y?y.OrdinaryOwnMetadataKeys(h,m):[]}function Gn(h){if(h===null)return 1;switch(typeof h){case"undefined":return 0;case"boolean":return 2;case"string":return 3;case"symbol":return 4;case"number":return 5;case"object":return h===null?1:6;default:return 6}}function N(h){return h===void 0}function Or(h){return h===null}function Hf(h){return typeof h=="symbol"}function se(h){return typeof h=="object"?h!==null:typeof h=="function"}function Uf(h,m){switch(Gn(h)){case 0:return h;case 1:return h;case 2:return h;case 3:return h;case 4:return h;case 5:return h}var y=m===3?"string":m===5?"number":"default",S=lc(h,n);if(S!==void 0){var k=S.call(h,y);if(se(k))throw new TypeError;return k}return $f(h,y==="default"?"number":y)}function $f(h,m){if(m==="string"){var y=h.toString;if(Rr(y)){var S=y.call(h);if(!se(S))return S}var k=h.valueOf;if(Rr(k)){var S=k.call(h);if(!se(S))return S}}else{var k=h.valueOf;if(Rr(k)){var S=k.call(h);if(!se(S))return S}var de=h.toString;if(Rr(de)){var S=de.call(h);if(!se(S))return S}}throw new TypeError}function ac(h){return!!h}function Wf(h){return""+h}function st(h){var m=Uf(h,3);return Hf(m)?m:Wf(m)}function cc(h){return Array.isArray?Array.isArray(h):h instanceof Object?h instanceof Array:Object.prototype.toString.call(h)==="[object Array]"}function Rr(h){return typeof h=="function"}function uc(h){return typeof h=="function"}function Kf(h){switch(Gn(h)){case 3:return!0;case 4:return!0;default:return!1}}function lc(h,m){var y=h[m];if(y!=null){if(!Rr(y))throw new TypeError;return y}}function fc(h){var m=lc(h,s);if(!Rr(m))throw new TypeError;var y=m.call(h);if(!se(y))throw new TypeError;return y}function dc(h){return h.value}function hc(h){var m=h.next();return m.done?!1:m}function pc(h){var m=h.return;m&&m.call(h)}function Ys(h){var m=Object.getPrototypeOf(h);if(typeof h!="function"||h===o||m!==o)return m;var y=h.prototype,S=y&&Object.getPrototypeOf(y);if(S==null||S===Object.prototype)return m;var k=S.constructor;return typeof k!="function"||k===h?m:k}function Mi(h){throw h}function Gf(){var h;!N(f)&&typeof r.Reflect<"u"&&!(f in r.Reflect)&&typeof r.Reflect.defineMetadata=="function"&&(h=zf(r.Reflect));var m,y,S,k=new l,de={registerProvider:pe,getProvider:je,setProvider:U};return de;function pe(B){if(!Object.isExtensible(de))throw new Error("Cannot add provider to a frozen registry.");switch(!0){case h===B:break;case N(m):m=B;break;case m===B:break;case N(y):y=B;break;case y===B:break;default:S===void 0&&(S=new c),S.add(B);break}}function ot(B,j){if(!N(m)){if(m.isProviderFor(B,j))return m;if(!N(y)){if(y.isProviderFor(B,j))return m;if(!N(S))for(var z=fc(S);;){var ee=hc(z);if(!ee)return;var Le=dc(ee);if(Le.isProviderFor(B,j))return pc(z),Le}}}if(!N(h)&&h.isProviderFor(B,j))return h}function je(B,j){var z=k.get(B),ee;return N(z)||(ee=z.get(j)),N(ee)&&(ee=ot(B,j),N(ee)||(N(z)&&(z=new a,k.set(B,z)),z.set(j,ee))),ee}function H(B){if(N(B))throw new TypeError;return m===B||y===B||!N(S)&&S.has(B)}function U(B,j,z){if(!H(z))throw new Error("Metadata provider not registered.");var ee=je(B,j);if(ee!==z){if(!N(ee))return!1;var Le=k.get(B);N(Le)&&(Le=new a,k.set(B,Le)),Le.set(j,z)}return!0}}function qf(){var h;return!N(f)&&se(r.Reflect)&&Object.isExtensible(r.Reflect)&&(h=r.Reflect[f]),N(h)&&(h=Gf()),!N(f)&&se(r.Reflect)&&Object.isExtensible(r.Reflect)&&Object.defineProperty(r.Reflect,f,{enumerable:!1,configurable:!1,writable:!1,value:h}),h}function Ff(h){var m=new l,y={isProviderFor:function(H,U){var B=m.get(H);return N(B)?!1:B.has(U)},OrdinaryDefineOwnMetadata:pe,OrdinaryHasOwnMetadata:k,OrdinaryGetOwnMetadata:de,OrdinaryOwnMetadataKeys:ot,OrdinaryDeleteMetadata:je};return g.registerProvider(y),y;function S(H,U,B){var j=m.get(H),z=!1;if(N(j)){if(!B)return;j=new a,m.set(H,j),z=!0}var ee=j.get(U);if(N(ee)){if(!B)return;if(ee=new a,j.set(U,ee),!h.setProvider(H,U,y))throw j.delete(U),z&&m.delete(H),new Error("Wrong provider for target.")}return ee}function k(H,U,B){var j=S(U,B,!1);return N(j)?!1:ac(j.has(H))}function de(H,U,B){var j=S(U,B,!1);if(!N(j))return j.get(H)}function pe(H,U,B,j){var z=S(B,j,!0);z.set(H,U)}function ot(H,U){var B=[],j=S(H,U,!1);if(N(j))return B;for(var z=j.keys(),ee=fc(z),Le=0;;){var mc=hc(ee);if(!mc)return B.length=Le,B;var Xf=dc(mc);try{B[Le]=Xf}catch(Jf){try{pc(ee)}finally{throw Jf}}Le++}}function je(H,U,B){var j=S(U,B,!1);if(N(j)||!j.delete(H))return!1;if(j.size===0){var z=m.get(U);N(z)||(z.delete(B),z.size===0&&m.delete(z))}return!0}}function zf(h){var m=h.defineMetadata,y=h.hasOwnMetadata,S=h.getOwnMetadata,k=h.getOwnMetadataKeys,de=h.deleteMetadata,pe=new l,ot={isProviderFor:function(je,H){var U=pe.get(je);return!N(U)&&U.has(H)?!0:k(je,H).length?(N(U)&&(U=new c,pe.set(je,U)),U.add(H),!0):!1},OrdinaryDefineOwnMetadata:m,OrdinaryHasOwnMetadata:y,OrdinaryGetOwnMetadata:S,OrdinaryOwnMetadataKeys:k,OrdinaryDeleteMetadata:de};return ot}function Hi(h,m,y){var S=g.getProvider(h,m);if(!N(S))return S;if(y){if(g.setProvider(h,m,I))return I;throw new Error("Illegal state.")}}})})(yc||(yc={}))});var zm={};Ve(zm,{parse:()=>Fm});var Mx=id(vc());var Ye={};Ve(Ye,{Any:()=>St,BaseBlock:()=>oe,BaseStringBlock:()=>ku,BitString:()=>xt,BmpString:()=>wo,Boolean:()=>mo,CharacterString:()=>Oo,Choice:()=>vs,Constructed:()=>le,DATE:()=>sp,DEFAULT_MAX_CONTENT_LENGTH:()=>Nh,DEFAULT_MAX_DEPTH:()=>Bh,DEFAULT_MAX_NODES:()=>kh,DateTime:()=>ap,Duration:()=>cp,EndOfContent:()=>Uh,Enumerated:()=>vo,GeneralString:()=>No,GeneralizedTime:()=>Ro,GraphicString:()=>ko,HexBlock:()=>Je,IA5String:()=>Bo,Integer:()=>lt,Null:()=>Ct,NumericString:()=>Eo,ObjectIdentifier:()=>Ao,OctetString:()=>It,Primitive:()=>Kr,PrintableString:()=>Co,RawData:()=>lp,RelativeObjectIdentifier:()=>So,Repeated:()=>Fi,Sequence:()=>be,Set:()=>ke,TIME:()=>up,TeletexString:()=>Io,TimeOfDay:()=>op,UTCTime:()=>ys,UniversalString:()=>_o,Utf8String:()=>Bt,ValueBlock:()=>me,VideotexString:()=>xo,ViewWriter:()=>$r,VisibleString:()=>gs,compareSchema:()=>bs,der:()=>pp,fromBER:()=>Ze,fromDER:()=>fp,verifySchema:()=>hp});var sd="[object ArrayBuffer]",od="[object SharedArrayBuffer]";function bc(e){return Object.prototype.toString.call(e)}function Ac(e){return e===DataView||e.prototype instanceof DataView}function ad(e){return Ac(e)?1:e.BYTES_PER_ELEMENT??1}function cd(e){if(ArrayBuffer.isView(e))return!0;if(!e||typeof e!="object")return!1;let t=e;return typeof t.byteOffset=="number"&&typeof t.byteLength=="number"&&er(t.buffer)}function Sc(e){let t=_(e),r=new Uint8Array(t.byteLength);return r.set(t),r}function Ui(e){return bc(e)===sd}function Fn(e){return typeof SharedArrayBuffer<"u"&&bc(e)===od}function er(e){return Ui(e)||Fn(e)}function zn(e){return cd(e)}function P(e){return er(e)||zn(e)}function tr(e){if(!P(e))throw new TypeError("Expected ArrayBuffer, SharedArrayBuffer, or ArrayBufferView")}function _(e){return tr(e),er(e)?new Uint8Array(e):new Uint8Array(e.buffer,e.byteOffset,e.byteLength)}function Pr(e){return Sc(e)}function R(e){if(tr(e),Ui(e))return e;let t=new ArrayBuffer(e.byteLength);return new Uint8Array(t).set(_(e)),t}function Qs(e){return tr(e),er(e)?e:e.byteOffset===0&&e.byteLength===e.buffer.byteLength?e.buffer:Sc(e).buffer}function Tr(e,t){if(tr(e),ArrayBuffer.isView(e)&&e.constructor===t)return e;let r=_(e),i=ad(t);if(r.byteOffset%i!==0||r.byteLength%i!==0)throw new RangeError(`Cannot create ${t.name} over unaligned byte range`);return Ac(t)?new t(r.buffer,r.byteOffset,r.byteLength):new t(r.buffer,r.byteOffset,r.byteLength/i)}function eo(e,t){return Tr(Pr(e),t)}function Xn(e){let t=[],r=0;for(let s of e){let o=_(s);t.push(o),r+=o.byteLength}let i=new Uint8Array(r),n=0;for(let s of t)i.set(s,n),n+=s.byteLength;return i}function $i(e,t,...r){let i,n;typeof t=="function"?(i=Array.from(e),n=t):P(e)?i=[e,t,...r].filter(P):(i=Array.from(e),t&&i.push(t),i.push(...r));let s=Xn(i);return n?Tr(s,n):s.buffer}function at(e,t,r={}){let i=_(e),n=_(t);if(!r.constantTime&&i.byteLength!==n.byteLength)return!1;let s=Math.max(i.byteLength,n.byteLength),o=i.byteLength^n.byteLength;for(let a=0;a<s;a++)o|=(i[a]??0)^(n[a]??0);return o===0}function Jn(e,t,r){let i=Number.isFinite(e)?Math.trunc(e):t;return i<=0?0:i>=r?r:i}function ud(e,t){let r=Jn(t?.start,0,e),i=Jn(t?.end,e,e);return i>=r?[r,i]:[r,r]}function ld(e,t){let r=Jn(t?.start,e,e),i=Jn(t?.end,0,e);return r>=i?[i,r]:[r,r]}function wc(e,t,r){let i=Number.isFinite(e)?Math.trunc(e):t;return i<0?Math.max(r+i,0):i>r?r:i}function fd(e){let t=new Uint8Array(e.length);for(let r=0;r<e.length;r++)t[r]=e.charCodeAt(r)&255;return t}function dd(e){return new TextEncoder().encode(e)}function Zn(e,t){return typeof e=="string"?t?.encoding==="utf8"?dd(e):fd(e):_(e)}function Yn(e,t,r){for(let i=0;i<t.byteLength;i++)if(e[r+i]!==t[i])return!1;return!0}function hd(e,t,r,i){let n=i?-1:1,s=i?t.length-1:0,o=new Uint32Array(t.length),a=0;for(let c=1;c<t.length;c++){let l=t[s+n*c];for(;a>0&&l!==t[s+n*a];)a=o[a-1];l===t[s+n*a]&&a++,o[c]=a}a=0;for(let c=r+s;c>=0&&c<e.length;c+=n){for(;a>0&&e[c]!==t[s+n*a];)a=o[a-1];if(e[c]===t[s+n*a]&&(a++,a===t.length))return i?c:c-a+1}return-1}function _c(e,t,r,i,n){if(t.length===0)return n?i:r;let s=i-r-t.length;if(s<0)return-1;if(s===0)return Yn(e,t,r)?r:-1;let o=r===0&&i===e.length?e:e.subarray(r,i),a=n?s:0,c=0,l=n?-1:1,f=o.length/32+2*t.length;for(;a>=0&&a<=s;){if(a=(n?o.lastIndexOf(t[c],a+c):o.indexOf(t[c],a+c))-c,a<0||a>s)return-1;let I=0;for(;I<t.length&&o[a+I]===t[I];)I++;if(I===t.length)return r+a;if(c=I,a+=l,f-=I+1,f<0)break}let g=pd(o,t,a,n);return g<0?-1:r+g}function pd(e,t,r,i){let n=t.length>16?t.subarray(0,16):t,s=t.length-1,o=t[0],a=t[s],c=e.length-t.length,l=i?-1:1;for(;r>=0&&r<=c;r+=l)if(e[r]===o&&e[r+s]===a&&Yn(e,n,r))return n===t?r:hd(e,t,r,i);return-1}function to(e,t,r){let i=_(e),n=Zn(t,r),[s,o]=ud(i.byteLength,r);return _c(i,n,s,o,!1)}function Ec(e,t,r){let i=_(e),n=Zn(t,r),[s,o]=ld(i.byteLength,r);return _c(i,n,s,o,!0)}function Cc(e,t,r){return to(e,t,r)!==-1}function Ic(e,t,r){let i=_(e),n=Zn(t,r);return n.byteLength>i.byteLength?!1:Yn(i,n,0)}function xc(e,t,r){let i=_(e),n=Zn(t,r);return n.byteLength>i.byteLength?!1:Yn(i,n,i.byteLength-n.byteLength)}function Bc(e,t,r){let i=_(e),n=wc(t,0,i.byteLength),s=wc(r,i.byteLength,i.byteLength);return s<=n?i.subarray(n,n):i.subarray(n,s)}function kc(e,t){let r=_(e),i=Number.isFinite(t)?Math.max(0,Math.trunc(t)):0;return i>=r.byteLength?r:r.subarray(r.byteLength-i)}function Nc(e){return Pr(e)}function Oc(e,t){let r=_(e),i=_(t),n=Math.min(r.byteLength,i.byteLength);for(let s=0;s<n;s++){if(r[s]<i[s])return-1;if(r[s]>i[s])return 1}return r.byteLength<i.byteLength?-1:r.byteLength>i.byteLength?1:0}var Qn={};Ve(Qn,{assertBufferSource:()=>tr,compare:()=>Oc,concat:()=>$i,concatToUint8Array:()=>Xn,copy:()=>Nc,endsWith:()=>xc,equal:()=>at,includes:()=>Cc,indexOf:()=>to,isArrayBuffer:()=>Ui,isArrayBufferLike:()=>er,isArrayBufferView:()=>zn,isBufferSource:()=>P,isSharedArrayBuffer:()=>Fn,lastIndexOf:()=>Ec,slice:()=>Bc,startsWith:()=>Ic,tail:()=>kc,toArrayBuffer:()=>R,toArrayBufferLike:()=>Qs,toUint8Array:()=>_,toUint8ArrayCopy:()=>Pr,toView:()=>Tr,toViewCopy:()=>eo});var Dr={};Ve(Dr,{binary:()=>md,decode:()=>ts,encode:()=>es,is:()=>Rc});var ro=8192;function es(e){let t=_(e);if(t.length<=ro)return Reflect.apply(String.fromCharCode,null,t);let r=[];for(let i=0;i<t.length;i+=ro)r.push(Reflect.apply(String.fromCharCode,null,t.subarray(i,i+ro)));return r.join("")}function ts(e){let t=new Uint8Array(e.length);for(let r=0;r<e.length;r++)t[r]=e.charCodeAt(r)&255;return t}function Rc(e){return typeof e=="string"}var md={encode:es,decode:ts,is:Rc};var O={};Ve(O,{decode:()=>Mc,encode:()=>so,format:()=>Uc,formats:()=>$c,hex:()=>Cd,is:()=>Lc,normalize:()=>no,parse:()=>Hc});var Tc=8192,Dc=Array.from({length:256},(e,t)=>t.toString(16).padStart(2,"0")),gd=Dc.map(e=>e.toUpperCase()),jr=new Int8Array(128).fill(-1);for(let e=0;e<16;e++){let t=e.toString(16);jr[t.charCodeAt(0)]=e,jr[t.toUpperCase().charCodeAt(0)]=e}var yd=[" ","	",`
`,"\r",":","-","."];function vd(e){if(e.separators==="none")return[];if(!e.separators||e.separators==="common")return yd;let t=[...e.separators].sort((r,i)=>i.length-r.length);for(let r of t)if(!r)throw new TypeError("Hex separators must be non-empty strings");return t}function bd(e,t,r){for(let i of r)if(e.startsWith(i,t))return i}function Ad(e){let t=/[A-F]/.test(e),r=/[a-f]/.test(e);return t&&!r?"upper":"lower"}function Sd(e){let t=/\r\n|\n/.exec(e);if(t)return t[0]===`\r
`?`\r
`:`
`}function Pc(e){return e.replace(/[^0-9a-f]/gi,"")}function wd(e){let t=0,r=0,i="",n=0;for(let[s]of e.matchAll(/[0-9A-Fa-f]+|[^0-9A-Fa-f]+/g)){if(n%2===0){if(r!==t||s.length%2!==0)return;t||=s.length,r=s.length}else if(i||=s,s!==i)return;n++}return n>=3&&r<=t?{size:t/2,separator:i}:void 0}function _d(e){let t=e.trim(),r=/^0x/i.test(t)?"0x":"",i=r?t.slice(2):t,n=Sd(i),s=i.split(/\r\n|\n/).filter(c=>c.length>0),o=wd(s[0]?.trim()??""),a={case:Ad(t),prefix:r};if(o&&(a.group=o),n&&s.length>1){let c=Pc(s[0]??"").length/2;c>0&&s.slice(0,-1).every(l=>Pc(l).length/2===c)&&(a.line={bytesPerLine:c,separator:n})}return a}function jc(e){return e<jr.length&&(jr[e]??-1)>=0}function Ed(e,t,r,i){let n=[],s=[],o=0;for(let a=t;a<e.length;){if(jc(e.charCodeAt(a))){s.push(e[a]),s.length===Tc&&(n.push(s.join("")),s.length=0),a++;continue}let c=bd(e,a,r);if(!c)throw new TypeError("Input is not valid hexadecimal text");if(i&&a===o)throw new TypeError("Hexadecimal text contains misplaced separators");a+=c.length,o=a}if(i&&o===e.length)throw new TypeError("Hexadecimal text must not end with a separator");return n.push(s.join("")),e.slice(0,t)+n.join("")}function io(e,t){let r=t.allowPrefix??!0,i=vd(t),n=e.trim();if(/^0x/i.test(n)){if(!r)throw new TypeError("Hexadecimal text must not include a 0x prefix");n=n.slice(2)}for(let s=0;s<n.length;s++)if(!jc(n.charCodeAt(s))){n=Ed(n,s,i,t.strict??!1);break}if(n.length%2!==0){if(!t.allowOddLength)throw new TypeError("Hexadecimal text must contain an even number of characters");n=`0${n}`}return n}function no(e,t={}){return io(e,t).toLowerCase()}function Lc(e,t={}){if(typeof e!="string")return!1;try{return io(e,t),!0}catch{return!1}}function so(e,t={}){let r=_(e),{line:i,group:n}=t;if(i&&(!Number.isInteger(i.bytesPerLine)||i.bytesPerLine<1))throw new RangeError("Hex bytesPerLine must be a positive integer");if(n&&(!i||r.length>0)&&(!Number.isInteger(n.size)||n.size<1))throw new RangeError("Hex group size must be a positive integer");let s=t.case==="upper"?gd:Dc,o=[],a=[],c=0;for(let l=0;l<r.length;l++){let f=l-c;i&&f===i.bytesPerLine?(a.push(i.separator??`
`),c=l):n&&f>0&&f%n.size===0&&a.push(n.separator),a.push(s[r[l]]),a.length>=Tc&&(o.push(a.join("")),a.length=0)}return o.push(a.join("")),`${t.prefix??""}${o.join("")}`}function Vc(e){let t=new Uint8Array(e.length/2);for(let r=0;r<t.length;r++){let i=jr[e.charCodeAt(r*2)],n=jr[e.charCodeAt(r*2+1)];t[r]=i<<4|n}return t}function Mc(e,t={}){return Vc(io(e,t))}function Hc(e,t={}){let r=no(e,t);return{bytes:Vc(r),format:_d(e),normalized:r}}function Uc(e,t){return so(e,t)}var $c={compact:Object.freeze({}),upper:Object.freeze({case:"upper"}),colon:Object.freeze({group:{size:1,separator:":"}}),colonUpper:Object.freeze({case:"upper",group:{size:1,separator:":"}}),groupsOf4:Object.freeze({group:{size:4,separator:" "}}),prefixed:Object.freeze({prefix:"0x"})},Cd={encode:so,decode:Mc,format:Uc,formats:$c,is:Lc,normalize:no,parse:Hc};var Lr={};Ve(Lr,{decode:()=>Kc,encode:()=>Wc,utf8:()=>Id});function Wc(e){return new TextEncoder().encode(e)}function Kc(e){return new TextDecoder("utf-8",{fatal:!1}).decode(_(e))}var Id={encode:Wc,decode:Kc};var Wi={};Ve(Wi,{decode:()=>Fc,encode:()=>qc,utf16:()=>xd});var oo=16384;function qc(e,t={}){let r=new ArrayBuffer(e.length*2),i=new DataView(r);for(let n=0;n<e.length;n++)i.setUint16(n*2,e.charCodeAt(n),t.littleEndian??!1);return new Uint8Array(r)}function Gc(e,t,r,i,n){let s=0;for(let o=t;o<r;o+=2)n[s++]=e.getUint16(o,i);return n.length=s,Reflect.apply(String.fromCharCode,null,n)}function Fc(e,t={}){let r=_(e),i=r.byteLength;if(i===0)return"";let n=new DataView(r.buffer,r.byteOffset,i);i%2!==0&&n.getUint16(i-1);let s=t.littleEndian??!1,o=[];if(i<=oo)return Gc(n,0,i,s,o);let a=[];for(let c=0;c<i;c+=oo){let l=Math.min(c+oo,i);a.push(Gc(n,c,l,s,o))}return a.join("")}var xd={encode:qc,decode:Fc};var Me={};Ve(Me,{base64:()=>Ki,decode:()=>Qc,encode:()=>Yc,is:()=>Zc,normalize:()=>ns,pad:()=>Xc});function zc(e){let t=globalThis.Buffer;return e==="base64"||t?.isEncoding?.(e)?t:void 0}function rs(e,t){let r=zc(t);if(!r)return;let i=_(e);return r.from(i.buffer,i.byteOffset,i.byteLength).toString(t)}function is(e,t){let r=zc(t);if(!r)return;let i=r.from(e,t);return i.byteLength===i.buffer.byteLength?new Uint8Array(i.buffer):new Uint8Array(i)}var Bd=/^[A-Za-z0-9+/]*={0,2}$/;function ns(e){return e.replace(/[\n\r\t ]/g,"")}function Xc(e){let t=e.length%4;return t?e+"=".repeat(4-t):e}function Jc(e){return e.length%4===0&&Bd.test(e)}function Zc(e){return typeof e=="string"&&Jc(ns(e))}function Yc(e,t){return rs(e,"base64")??btoa(es(e))}function Qc(e,t){let r=ns(e);if(!Jc(r))throw new TypeError("Input is not valid Base64 text");return is(r,"base64")??ts(atob(r))}var Ki={encode:Yc,decode:Qc,is:Zc,normalize:ns,pad:Xc};var ct={};Ve(ct,{base64url:()=>Od,decode:()=>iu,encode:()=>ru,is:()=>tu,normalize:()=>ss});var kd=/^[A-Za-z0-9_-]*$/,Nd=/^[A-Za-z0-9_-]*={0,2}$/;function ss(e){return e.replace(/[\n\r\t ]/g,"")}function eu(e,t){return(t?.allowPadding&&e.length%4===0?Nd:kd).test(e)}function tu(e,t={}){return typeof e=="string"&&eu(ss(e),t)}function ru(e,t){return rs(e,"base64url")??Ki.encode(e).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"")}function iu(e,t={}){let r=ss(e);if(!eu(r,t))throw new TypeError("Input is not valid Base64Url text");if(r.length%4===1)throw new TypeError("Input is not valid Base64 text");return is(r,"base64url")??Ki.decode(Ki.pad(r.replace(/-/g,"+").replace(/_/g,"/")))}var Od={encode:ru,decode:iu,is:tu,normalize:ss};var bt={};Ve(bt,{decode:()=>au,decodeBigInt:()=>as,encode:()=>os,uint:()=>Pd});function ao(e=8){if(!Number.isInteger(e)||e<1||e>8)throw new RangeError("bitsPerByte must be an integer from 1 to 8");return e}function nu(e,t=e){if(!Number.isInteger(t)||t<0)throw new RangeError("length must be a non-negative integer");if(e>t)throw new RangeError(`Value does not fit into ${t} byte(s)`);return new Uint8Array(t)}var vt=24,Gi=vt/4;function Rd(e,t,r){let i=e.toString(16),n=i.length%Gi||Gi,s=Number.parseInt(i.slice(0,n),16),o=(i.length-n)*4,a=32-Math.clz32(s)+o,c=Math.max(1,Math.ceil(a/t)),l=nu(c,r),f=(1<<t)-1,g=c*t-o;for(let I=l.length-c;I<l.length;I++){if(g<t){let W=Number.parseInt(i.slice(n,n+Gi),16);n+=Gi,s=s<<vt|W,g+=vt}g-=t,l[I]=s>>>g&f,s&=(1<<g)-1}return l}function os(e,t={}){let r=ao(t.bitsPerByte);if(typeof e=="bigint"){if(e<0n)throw new RangeError("Unsigned integer must not be negative");return Rd(e,r,t.length)}if(!Number.isSafeInteger(e)||e<0)throw new RangeError("Unsigned integer must be a non-negative safe integer; use bigint for larger values");let i=[],n=2**r;do i.push(e%n),e=Math.floor(e/n);while(e>0);let s=nu(i.length,t.length);return s.set(i.reverse(),s.length-i.length),s}function su(e,t){return new RangeError(`Byte 0x${e.toString(16)} exceeds ${t} bits`)}function as(e,t={}){let r=ao(t.bitsPerByte),i=_(e),n=0;for(;n<i.length&&i[n]===0;)n++;let s=(i.length-n)*r;if(s<=53)return BigInt(ou(i,r,n));let o=1<<r,a=[],c=(vt-s%vt)%vt,l=0;for(let f=n;f<i.length;f++){let g=i[f];if(g>=o)throw su(g,r);l=l<<r|g,c+=r,c>=vt&&(c-=vt,a.push((l>>>c).toString(16).padStart(Gi,"0")),l&=(1<<c)-1)}return BigInt(`0x${a.join("")}`)}function ou(e,t,r){let i=2**t,n=0;for(let s=r;s<e.length;s++){let o=e[s];if(o>=i)throw su(o,t);if(n>(Number.MAX_SAFE_INTEGER-o)/i)throw new RangeError("Value exceeds Number.MAX_SAFE_INTEGER; use decodeBigInt instead");n=n*i+o}return n}function au(e,t={}){let r=ao(t.bitsPerByte);return ou(_(e),r,0)}var Pd={encode:os,decode:au,decodeBigInt:as};var rr={};Ve(rr,{decode:()=>uu,decodeBigInt:()=>co,encode:()=>cu,int:()=>Dd,isMinimal:()=>lu});function Td(e){if(typeof e=="bigint")return e;if(!Number.isSafeInteger(e))throw new RangeError("Integer must be a safe integer; use bigint for larger values");return BigInt(e)}function cu(e,t={}){let r=Td(e),i=r<0n,n=os(i?~r:r),s=n.length+(n[0]>>>7),o=t.length??s;if(!Number.isInteger(o)||o<1)throw new RangeError("length must be a positive integer");if(s>o)throw new RangeError(`Value does not fit into ${o} byte(s)`);if(o>n.length){let a=new Uint8Array(o);a.set(n,o-n.length),n=a}if(i)for(let a=0;a<n.length;a++)n[a]^=255;return n}function co(e){let t=_(e);if(!t.byteLength)throw new RangeError("Two's complement input must not be empty");let r=as(t);return t[0]&128?r-(1n<<BigInt(t.byteLength*8)):r}function uu(e){let t=co(e);if(t>BigInt(Number.MAX_SAFE_INTEGER)||t<BigInt(Number.MIN_SAFE_INTEGER))throw new RangeError("Value is outside the safe integer range; use decodeBigInt instead");return Number(t)}function lu(e){let t=_(e);if(t.byteLength<2)return t.byteLength===1;let r=t[0]===0&&(t[1]&128)===0,i=t[0]===255&&(t[1]&128)!==0;return!r&&!i}var Dd={encode:cu,decode:uu,decodeBigInt:co,isMinimal:lu};function qi(e){let t=0,r=0;for(let n=0;n<e.length;n++){let s=e[n];t+=s.byteLength}let i=new Uint8Array(t);for(let n=0;n<e.length;n++){let s=e[n];i.set(s instanceof Uint8Array?s:new Uint8Array(s),r),r+=s.byteLength}return i.buffer}function Ee(e,t,r,i){return t instanceof Uint8Array?t.byteLength?r<0?(e.error="Wrong parameter: inputOffset less than zero",!1):i<0?(e.error="Wrong parameter: inputLength less than zero",!1):t.byteLength-r-i<0?(e.error="End of input reached before message was fully decoded (inconsistent offset and length values)",!1):!0:(e.error="Wrong parameter: inputBuffer has zero length",!1):(e.error="Wrong parameter: inputBuffer must be 'Uint8Array'",!1)}var $r=class{constructor(){this.items=[]}write(e){this.items.push(e instanceof ArrayBuffer?e:qi([e]))}final(){return qi(this.items)}},jd=$r.prototype.write,Ld=$r.prototype.final,He=new ArrayBuffer(0),Wr=new Uint8Array(0),Vd="EndOfContent",Md="OCTET STRING",Hd="BIT STRING";function Je(e){return class extends e{static{this.NAME="hexBlock"}get valueHex(){return this.valueHexView.slice().buffer}set valueHex(r){this.valueHexView=new Uint8Array(r)}constructor(...r){super(...r);let i=r[0]||{};this.isHexOnly=i.isHexOnly??!1,this.valueHexView=i.valueHex?_(i.valueHex):Wr}fromBER(r,i,n,s){let o=r instanceof ArrayBuffer?new Uint8Array(r):r;if(!Ee(this,o,i,n))return-1;let a=i+n;return this.valueHexView=o.subarray(i,a),this.valueHexView.length?(this.blockLength=n,a):(this.warnings.push("Zero buffer length"),i)}toBER(r=!1){return this.isHexOnly?r?new ArrayBuffer(this.valueHexView.byteLength):this.valueHexView.buffer instanceof ArrayBuffer&&this.valueHexView.byteLength===this.valueHexView.buffer.byteLength?this.valueHexView.buffer:R(this.valueHexView):(this.error="Flag 'isHexOnly' is not set, abort",He)}toJSON(){return{...super.toJSON(),isHexOnly:this.isHexOnly,valueHex:O.encode(this.valueHexView)}}}}var zi=class{static{this.NAME="baseBlock"}static blockName(){return this.NAME}get valueBeforeDecode(){return this.valueBeforeDecodeView.slice().buffer}set valueBeforeDecode(e){this.valueBeforeDecodeView=new Uint8Array(e)}constructor({blockLength:e=0,error:t="",warnings:r=[],valueBeforeDecode:i=Wr}={}){this.blockLength=e,this.error=t,this.warnings=r,this.valueBeforeDecodeView=_(i)}toJSON(){return{blockName:this.constructor.NAME,blockLength:this.blockLength,error:this.error,warnings:this.warnings,valueBeforeDecode:O.encode(this.valueBeforeDecodeView)}}},me=class extends zi{static{this.NAME="valueBlock"}fromBER(e,t,r,i){throw TypeError("User need to make a specific function in a class which extends 'ValueBlock'")}toBER(e,t){throw TypeError("User need to make a specific function in a class which extends 'ValueBlock'")}};function lo(e){try{return bt.decode(e,{bitsPerByte:7})}catch{return}}function ds(e){try{if(typeof e!="bigint")return bt.encode(e,{bitsPerByte:7});if(e<0n)return;let t=e.toString(16),r=(t.length-1)*4+32-Math.clz32(parseInt(t[0],16)),i=new Uint8Array(Math.max(1,Math.ceil(r/7))),n=i.length;for(let s=t.length;s>0;s-=7){let o=parseInt(t.slice(Math.max(0,s-7),s),16);for(let a=0;a<4&&n>0;a++)i[--n]=o&127,o>>>=7}return i}catch{return}}function bu(e){if(!e.byteLength)return BigInt(0);let t=BigInt(`0x${O.encode(e)}`);return e[0]&128?t-(BigInt(1)<<BigInt(e.byteLength*8)):t}function Ud(e){let t=((e<0?-e-BigInt(1):e).toString(2).length>>3)+1,r=e<0?e+(BigInt(1)<<BigInt(t*8)):e;return O.decode(r.toString(16).padStart(t*2,"0"))}var Xi=class extends Je(zi){static{this.NAME="identificationBlock"}constructor({idBlock:e={}}={}){super(),e?(this.isHexOnly=e.isHexOnly??!1,this.valueHexView=e.valueHex?_(e.valueHex):Wr,this.tagClass=e.tagClass??-1,this.tagNumber=e.tagNumber??-1,this.isConstructed=e.isConstructed??!1):(this.tagClass=-1,this.tagNumber=-1,this.isConstructed=!1)}toBER(e=!1){let t=0;switch(this.tagClass){case 1:t|=0;break;case 2:t|=64;break;case 3:t|=128;break;case 4:t|=192;break;default:return this.error="Unknown tag class",He}if(this.isConstructed&&(t|=32),this.tagNumber<31&&!this.isHexOnly){let i=new Uint8Array(1);if(!e){let n=this.tagNumber;n&=31,t|=n,i[0]=t}return i.buffer}if(!this.isHexOnly){let i=ds(this.tagNumber);if(!i)return this.error="Error during encoding tag number",He;let n=i.byteLength,s=new Uint8Array(n+1);if(s[0]=t|31,!e){for(let o=0;o<n-1;o++)s[o+1]=i[o]|128;s[n]=i[n-1]}return s.buffer}let r=new Uint8Array(this.valueHexView.byteLength+1);if(r[0]=t|31,!e){let i=this.valueHexView;for(let n=0;n<i.length-1;n++)r[n+1]=i[n]|128;r[this.valueHexView.byteLength]=i[i.length-1]}return r.buffer}fromBER(e,t,r,i){let n=_(e);if(!Ee(this,n,t,r))return-1;let s=Number.isInteger(t)&&Number.isInteger(r),o=s?n:n.subarray(t,t+r),a=s?t:0,c=s?r:o.length;if(c===0)return this.error="Zero buffer length",-1;switch(o[a]&192){case 0:this.tagClass=1;break;case 64:this.tagClass=2;break;case 128:this.tagClass=3;break;case 192:this.tagClass=4;break;default:return this.error="Unknown tag class",-1}this.isConstructed=(o[a]&32)===32,this.isHexOnly=!1;let l=o[a]&31;if(l!==31)this.tagNumber=l,this.blockLength=1;else{let f=0;for(;;){let W=f+1;if(W>=c)return this.error="End of input reached before message was fully decoded",-1;if(f++,(o[a+W]&128)===0)break}this.blockLength=f+1;let g=this.valueHexView=new Uint8Array(f);for(let W=0;W<f;W++)g[W]=o[a+W+1]&127;let I=this.blockLength<=9?lo(g):void 0;I!==void 0?this.tagNumber=I:(this.isHexOnly=!0,this.warnings.push("Tag too long, represented as hex-coded"))}if(i?.encodingRules!=="DER"&&this.tagClass===1&&this.isConstructed)switch(this.tagNumber){case 1:case 2:case 5:case 6:case 9:case 13:case 14:case 23:case 24:case 31:case 32:case 33:case 34:return this.error="Constructed encoding used for primitive type",-1}return t+this.blockLength}toJSON(){return{...super.toJSON(),tagClass:this.tagClass,tagNumber:this.tagNumber,isConstructed:this.isConstructed}}},$d=Xi.prototype.toBER,Wd=Xi.prototype.fromBER,Ji=class extends zi{static{this.NAME="lengthBlock"}constructor({lenBlock:e={}}={}){super(),this.isIndefiniteForm=e.isIndefiniteForm??!1,this.longFormUsed=e.longFormUsed??!1,this.length=e.length??0}fromBER(e,t,r){let i=_(e);if(!Ee(this,i,t,r))return-1;let n=Number.isInteger(t)&&Number.isInteger(r),s=n?i:i.subarray(t,t+r),o=n?t:0,a=n?r:s.length;if(a===0)return this.error="Zero buffer length",-1;if(s[o]===255)return this.error="Length block 0xFF is reserved by standard",-1;if(this.isIndefiniteForm=s[o]===128,this.isIndefiniteForm)return this.blockLength=1,t+this.blockLength;if(this.longFormUsed=!!(s[o]&128),this.longFormUsed===!1)return this.length=s[o],this.blockLength=1,t+this.blockLength;let c=s[o]&127;if(c>8)return this.error="Too big integer",-1;if(c+1>a)return this.error="End of input reached before message was fully decoded",-1;let l=t+1,f=i.subarray(l,l+c);f[0]===0&&this.warnings.push("Needlessly long encoded length");try{this.length=bt.decode(f)}catch{return this.error="Too big integer",-1}return this.longFormUsed&&this.length<=127&&this.warnings.push("Unnecessary usage of long length form"),this.blockLength=c+1,t+this.blockLength}toBER(e=!1){let t,r;if(this.length>127&&(this.longFormUsed=!0),this.isIndefiniteForm)return t=new ArrayBuffer(1),e===!1&&(r=new Uint8Array(t),r[0]=128),t;if(this.longFormUsed){let i;try{i=bt.encode(this.length)}catch{return this.error="Too big length",He}return t=new ArrayBuffer(i.byteLength+1),e||(r=new Uint8Array(t),r[0]=i.byteLength|128,r.set(i,1)),t}return t=new ArrayBuffer(1),e===!1&&(r=new Uint8Array(t),r[0]=this.length),t}toJSON(){return{...super.toJSON(),isIndefiniteForm:this.isIndefiniteForm,longFormUsed:this.longFormUsed,length:this.length}}},Kd=Ji.prototype.toBER,Gd=Ji.prototype.fromBER,E={},qd=eh(Uint8Array.prototype,"slice"),Fd=Object.getOwnPropertyDescriptor(Uint8Array.prototype,"constructor")?.value,zd=Object.getOwnPropertyDescriptor(Array.prototype,Symbol.iterator)?.value,fu=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),"byteLength")?.get,Xd=16384,Au=64,us;function Jd(e,t){let r=t||us;if(!r){us=void 0;return}us={...r,...e}}function X(e,t){let r=Object.getOwnPropertyDescriptor(e,t);if(!(!r||!("value"in r)))return r.value}function Zd(e){if(!(!fu||!e||typeof e!="object"))try{let t=fu.call(e);return typeof t=="number"?t:void 0}catch{return}}function Su(e,t){if(t>Au||!e||typeof e!="object")return!1;let r=Object.getOwnPropertyDescriptor(e,"valueBlock");if(!r||!("value"in r))return!1;let i=r.value;if(!i||typeof i!="object")return!1;let n=Object.getOwnPropertyDescriptor(i,"valueHexView");if(n){if(!("value"in n))return!1;let l=Zd(n.value);return l!==void 0&&l>=Xd}let s=Object.getOwnPropertyDescriptor(i,"value");if(!s||!("value"in s)||!Array.isArray(s.value))return!1;let o=s.value,a=Object.getOwnPropertyDescriptor(o,"length");if(!a||!("value"in a)||a.value!==1)return!1;let c=Object.getOwnPropertyDescriptor(o,"0");return!c||!("value"in c)?!1:Su(c.value,t+1)}function Yd(e){try{return Su(e,0)}catch{return!1}}function du(e,t){return!!e&&"value"in e&&e.value===t&&e.writable===!0&&e.enumerable===!1&&e.configurable===!0}function Qd(e){return du(Object.getOwnPropertyDescriptor(e.ViewWriter.prototype,"write"),e.originalWriterWrite)&&du(Object.getOwnPropertyDescriptor(e.ViewWriter.prototype,"final"),e.originalWriterFinal)}function eh(e,t){let r=e;for(;r;){let i=Object.getOwnPropertyDescriptor(r,t);if(i)return"value"in i&&typeof i.value=="function"?{declaringPrototype:r,method:i.value}:void 0;r=Object.getPrototypeOf(r)}}function th(e,t,r){if(!r)return!1;let i=e;for(;i;){let n=Object.getOwnPropertyDescriptor(i,t);if(i===r.declaringPrototype)return!!n&&"value"in n&&n.value===r.method;if(n)return!1;i=Object.getPrototypeOf(i)}return!1}function Ur(e,t,r,i){if(Object.prototype.hasOwnProperty.call(e,r)||Object.getPrototypeOf(e)!==t)return!1;let n=Object.getOwnPropertyDescriptor(t,r);return!!n&&"value"in n&&n.value===i}function rh(e,t,r,i){if(Object.prototype.hasOwnProperty.call(e,t))return!1;let n=Object.getPrototypeOf(e),s=Object.getPrototypeOf(i.prototype);if(n!==i.prototype||Object.getPrototypeOf(n)!==s||n&&Object.getOwnPropertyDescriptor(n,t))return!1;let o=Object.getOwnPropertyDescriptor(s,t);return!!o&&"value"in o&&o.value===r}function fo(e,t=!1){if(!(e instanceof Uint8Array)||Object.getPrototypeOf(e)!==Uint8Array.prototype)return;for(let i of["buffer","byteOffset","byteLength","length","slice","constructor"])if(Object.prototype.hasOwnProperty.call(e,i))return;let r=Object.getOwnPropertyDescriptor(Uint8Array.prototype,"constructor");if(!(!r||!("value"in r)||r.value!==Fd)&&th(Uint8Array.prototype,"slice",qd)){try{let i=e.buffer;if(!(i instanceof ArrayBuffer)||Object.getPrototypeOf(i)!==ArrayBuffer.prototype||Object.prototype.hasOwnProperty.call(i,"byteLength")||e.byteLength!==e.length||!t&&e.byteLength===0||e.byteOffset<0||e.byteOffset+e.byteLength>i.byteLength)return}catch{return}return e}}function ih(e,t,r){if(Object.getPrototypeOf(e)!==r.LocalIdentificationBlock.prototype||!Ur(e,r.LocalIdentificationBlock.prototype,"toBER",r.originalIdentificationToBER))return!1;let i=X(e,"tagClass"),n=X(e,"tagNumber"),s=X(e,"isConstructed"),o=X(e,"isHexOnly"),a=X(e,"valueHexView");return typeof i!="number"||!Number.isInteger(i)||i<1||i>4||typeof n!="number"||!Number.isInteger(n)||n<0||s!==t||typeof o!="boolean"?!1:o?!!fo(a):Number.isSafeInteger(n)}function nh(e,t,r){if(Object.getPrototypeOf(e)!==r.LocalLengthBlock.prototype||!Ur(e,r.LocalLengthBlock.prototype,"toBER",r.originalLengthToBER))return!1;let i=X(e,"isIndefiniteForm"),n=X(e,"longFormUsed"),s=Object.getOwnPropertyDescriptor(e,"length"),o=s&&"value"in s?s.value:void 0,a=Object.getOwnPropertyDescriptor(e,"longFormUsed");return typeof i=="boolean"&&(i===!1||t)&&typeof n=="boolean"&&!!a&&"value"in a&&a.writable===!0&&!!s&&"value"in s&&s.writable===!0&&typeof o=="number"&&Number.isSafeInteger(o)&&o>=0}function sh(e,t,r){let i=X(e,"idBlock"),n=X(e,"lenBlock");return!!i&&!!n&&ih(i,t,r)&&nh(n,t,r)}function oh(e,t){let r=X(e,"valueBlock");if(!r||Object.getPrototypeOf(r)!==t.LocalConstructedValueBlock.prototype||!Ur(r,t.LocalConstructedValueBlock.prototype,"toBER",t.originalConstructedToBER))return;let i=X(r,"value");if(!Array.isArray(i)||Object.getPrototypeOf(i)!==Array.prototype)return;let n=Object.getOwnPropertyDescriptor(i,"length");if(!n||!("value"in n)||n.value!==1||Object.prototype.hasOwnProperty.call(i,Symbol.iterator))return;let s=Object.getOwnPropertyDescriptor(Array.prototype,Symbol.iterator);if(!s||!("value"in s)||s.value!==zd)return;let o=Object.getOwnPropertyDescriptor(i,"0");if(!(!o||!("value"in o))&&Object.getOwnPropertyNames(i).length===2)return o.value}function ah(e,t){let r=X(e,"valueBlock");if(!r||Object.getPrototypeOf(r)!==t.LocalBitStringValueBlock.prototype||!Ur(r,t.LocalBitStringValueBlock.prototype,"toBER",t.originalBitStringToBER)||X(r,"isConstructed")!==!1)return;let i=X(r,"unusedBits");if(typeof i!="number"||!Number.isInteger(i)||i<0||i>7)return;let n=fo(X(r,"valueHexView"),!0);if(n)return{payload:n,prefix:Uint8Array.of(n.byteLength?i:0)}}function ch(e,t,r){let i=X(e,"valueBlock");if(i){if(t==="integer"){if(Object.getPrototypeOf(i)!==r.LocalIntegerValueBlock.prototype||!Ur(i,r.LocalIntegerValueBlock.prototype,"toBER",r.originalIntegerToBER))return}else if(t==="octet"){if(Object.getPrototypeOf(i)!==r.LocalOctetStringValueBlock.prototype||!Ur(i,r.LocalOctetStringValueBlock.prototype,"toBER",r.originalOctetStringToBER)||X(i,"isConstructed")!==!1)return}else if(Object.getPrototypeOf(i)!==r.LocalPrimitiveValueBlock.prototype||!rh(i,"toBER",r.originalPrimitiveToBER,r.LocalPrimitiveValueBlock))return;if(!(t==="primitive"&&X(i,"isHexOnly")!==!0)&&typeof X(i,"isHexOnly")=="boolean")return fo(X(i,"valueHexView"))}}function uh(e,t){if(Object.prototype.hasOwnProperty.call(e,"toBER"))return!1;let r=e;for(;r;){let i=Object.getOwnPropertyDescriptor(r,"toBER");if(i)return"value"in i&&i.value===t.originalBaseBlockToBER;r=Object.getPrototypeOf(r)}return!1}function cs(e,t,r){let i=r[t];return!!i&&Object.getPrototypeOf(e)===i.prototype}function lh(e,t){return Object.getPrototypeOf(e)===t.Sequence.prototype||Object.getPrototypeOf(e)===t.Set.prototype||Object.getPrototypeOf(e)===t.Constructed.prototype}function wu(e,t,r){if(!(t>Au||!e||typeof e!="object"))try{if(!uh(e,r))return;let i=cs(e,"BitString",r)?"bit":cs(e,"Integer",r)?"integer":cs(e,"OctetString",r)?"octet":cs(e,"Primitive",r)?"primitive":void 0,n=i===void 0&&lh(e,r);if(!i&&!n||!sh(e,n,r))return;let s=X(e,"idBlock"),o=X(e,"lenBlock");if(!s||!o)return;if(i){let f=i==="bit"?ah(e,r):void 0,g=i==="bit"?f?.payload:ch(e,i,r);return g?{block:e,kind:i,idBlock:s,lenBlock:o,indefinite:!1,payload:g,prefix:f?.prefix}:void 0}let a=oh(e,r),c=a&&wu(a,t+1,r),l=X(o,"isIndefiniteForm");return c?{block:e,kind:"constructed",idBlock:s,lenBlock:o,indefinite:l===!0,child:c}:void 0}catch{return}}function _u(e,t,r){let i=Reflect.apply(r.originalIdentificationToBER,e.idBlock,[t]);if(!(i instanceof ArrayBuffer)||i.byteLength===0)throw TypeError("Built-in identifier encoding failed");let n;e.kind==="constructed"?n=_u(e.child,t,r):n=e.payload;let s=(n instanceof Uint8Array?n.byteLength:n.total)+(e.prefix?.byteLength??0),o;if(e.indefinite)o=Uint8Array.of(128).buffer;else if(e.lenBlock.length=s,o=Reflect.apply(r.originalLengthToBER,e.lenBlock,[t]),!(o instanceof ArrayBuffer)||o.byteLength===0)throw TypeError("Built-in length encoding failed");let a=i.byteLength+o.byteLength+s+(e.indefinite?2:0);if(!Number.isSafeInteger(a))throw RangeError("Built-in encoding is too large");return{id:i,len:o,payload:n,length:s,total:a,indefinite:e.indefinite,prefix:e.prefix}}function Eu(e,t,r,i){return t.set(new Uint8Array(e.id),r),r+=e.id.byteLength,t.set(new Uint8Array(e.len),r),r+=e.len.byteLength,e.prefix&&(i||t.set(e.prefix,r),r+=e.prefix.byteLength),e.payload instanceof Uint8Array?(i||t.set(e.payload,r),r+=e.payload.byteLength):r=Eu(e.payload,t,r,i),e.indefinite&&(r+=2),r}function fh(e,t=!1){let r=us;if(!r||!Qd(r))return;let i=wu(e,0,r);if(!i)return;let n=_u(i,t,r),s=new Uint8Array(n.total);return Eu(n,s,0,t),s.buffer}var oe=class extends zi{static{this.NAME="BaseBlock"}constructor({name:e="",optional:t=!1,primitiveSchema:r,...i}={},n){super(i),this.name=e,this.optional=t,r&&(this.primitiveSchema=r),this.idBlock=new Xi(i),this.lenBlock=new Ji(i),this.valueBlock=n?new n(i):new me(i)}fromBER(e,t,r,i){let n=this.valueBlock.fromBER(e,t,this.lenBlock.isIndefiniteForm?r:this.lenBlock.length,i);return n===-1?(this.error=this.valueBlock.error,n):(this.idBlock.error.length||(this.blockLength+=this.idBlock.blockLength),this.lenBlock.error.length||(this.blockLength+=this.lenBlock.blockLength),this.valueBlock.error.length||(this.blockLength+=this.valueBlock.blockLength),n)}toBER(e,t){let r=t||new $r;if(!t&&(Cu(this),(e===!0||e===!1||e===void 0)&&Yd(this))){let n=fh(this,e===!0);if(n)return n}let i=this.idBlock.toBER(e);if(r.write(i),this.lenBlock.isIndefiniteForm)r.write(new Uint8Array([128]).buffer),this.valueBlock.toBER(e,r),r.write(new ArrayBuffer(2));else{let n=this.valueBlock.toBER(e);this.lenBlock.length=n.byteLength;let s=this.lenBlock.toBER(e);r.write(s),r.write(n)}return t?He:r.final()}toJSON(){let e={...super.toJSON(),idBlock:this.idBlock.toJSON(),lenBlock:this.lenBlock.toJSON(),valueBlock:this.valueBlock.toJSON(),name:this.name,optional:this.optional};return this.primitiveSchema&&(e.primitiveSchema=this.primitiveSchema.toJSON()),e}toString(e="ascii"){return e==="ascii"?this.onAsciiEncoding():O.encode(this.toBER())}onAsciiEncoding(){return`${this.constructor.NAME} : ${O.encode(this.valueBlock.valueBeforeDecodeView)}`}isEqual(e){if(this===e)return!0;if(!(e instanceof this.constructor))return!1;let t=this.toBER(),r=e.toBER();return Qn.equal(t,r)}},dh=oe.prototype.toBER;function Cu(e){if(e instanceof E.Constructed)for(let t of e.valueBlock.value)Cu(t)&&(e.lenBlock.isIndefiniteForm=!0);return!!e.lenBlock?.isIndefiniteForm}function Iu(e,t,r,i,n,s,o=!1){if(t<1||t>12)return"month";let a=e%4===0&&(e%100!==0||e%400===0),c=t===2?a?29:28:[4,6,9,11].includes(t)?30:31;if(r<1||r>c)return"day";if(i>23)return"hour";if(n>59)return"minute";if(s>59&&!(o&&s===60&&i===23&&n===59&&r===c))return"second"}var hh={1:"primitive",2:"primitive",3:"primitive",4:"primitive",5:"primitive",6:"primitive",10:"primitive",12:"primitive",13:"primitive",16:"constructed",17:"constructed",18:"primitive",19:"primitive",20:"primitive",21:"primitive",22:"primitive",23:"primitive",24:"primitive",25:"primitive",26:"primitive",27:"primitive",28:"primitive",30:"primitive"};function uo(e){return{code:"UNSUPPORTED_DER_TYPE",message:`DER validation is not supported for UNIVERSAL tag ${e}`}}function ph(e,t){if((e[0]&31)===31&&(e[1]===128||e.length===2&&e[1]<31))return{code:"NON_MINIMAL_TAG",message:"DER requires a minimally encoded tag"};if(t[0]===128)return{code:"INDEFINITE_LENGTH",message:"DER requires a definite length"};if((t[0]&128)!==0&&(t[1]===0||t.length===2&&t[1]<128))return{code:"NON_MINIMAL_LENGTH",message:"DER requires a minimally encoded length"}}function xu(e,t){if(e===0)return{code:"UNEXPECTED_EOC",message:"End-of-contents is not permitted in DER"};if(e===15||e>=37)return{code:"INVALID_FORM",message:`UNIVERSAL tag ${e} is reserved`};let r=hh[e];if(!r)return uo(e);if(t!==(r==="constructed"))return{code:"INVALID_FORM",message:`DER requires ${r} encoding for UNIVERSAL tag ${e}`}}function mh(e){if(e.length===0)return{code:"EMPTY_VALUE",message:"INTEGER and ENUMERATED contents must not be empty",contentOffset:0};if(e.length>1&&(e[0]===0&&(e[1]&128)===0||e[0]===255&&(e[1]&128)!==0))return{code:"NON_MINIMAL_INTEGER",message:"INTEGER and ENUMERATED require a minimal two's complement encoding",contentOffset:0}}function gh(e){if(e.length===0)return{code:"EMPTY_VALUE",message:"BIT STRING contents must include the unused-bits octet",contentOffset:0};let t=e[0];if(t>7||t!==0&&e.length===1)return{code:"BIT_STRING_UNUSED_BITS",message:"BIT STRING has an invalid unused-bit count",contentOffset:0};if(t!==0&&(e[e.length-1]&(1<<t)-1)!==0)return{code:"BIT_STRING_PADDING",message:"DER requires BIT STRING padding bits to be zero",contentOffset:e.length-1}}function yh(e){if(e.length===0)return{code:"EMPTY_VALUE",message:"OBJECT IDENTIFIER and RELATIVE-OID contents must not be empty",contentOffset:0};let t=!0;for(let r=0;r<e.length;r++){let i=e[r];if(t&&i===128)return{code:"INVALID_OID",message:"OID subidentifiers must use minimal base-128 encoding",contentOffset:r};t=(i&128)===0}if(!t)return{code:"INVALID_OID",message:"OID subidentifier is not terminated",contentOffset:e.length-1}}function ir(e){return{code:"INVALID_STRING",message:"String contents are invalid for the declared UNIVERSAL type",contentOffset:e}}function vh(e){for(let t=0;t<e.length;){let r=t,i=e[t++];if(i<=127)continue;let n,s=128,o=191;if(i>=194&&i<=223)n=1;else if(i>=224&&i<=239)n=2,i===224&&(s=160),i===237&&(o=159);else if(i>=240&&i<=244)n=3,i===240&&(s=144),i===244&&(o=143);else return ir(r);if(t+n>e.length)return ir(r);if(e[t]<s||e[t]>o)return ir(t);t++;for(let a=1;a<n;a++,t++)if(e[t]<128||e[t]>191)return ir(t)}}function bh(e,t){for(let r=0;r<t.length;r++){let i=t[r],n;switch(e){case 18:n=i===32||i>=48&&i<=57;break;case 19:n=i>=65&&i<=90||i>=97&&i<=122||i>=48&&i<=57||" '()+,-./:=?".includes(String.fromCharCode(i));break;case 22:n=i<=127;break;default:n=i>=32&&i<=126}if(!n)return ir(r)}}function hu(e,t){if(e.length%t!==0)return ir(e.length-e.length%t);for(let r=0;r<e.length;r+=t){let i=0;for(let n=0;n<t;n++)i=i*256+e[r+n];if(i>=55296&&i<=57343||i>1114111)return ir(r)}}function Be(e,t){return{code:"INVALID_TIME",message:e,...t===void 0?{}:{contentOffset:t}}}function Vr(e,t,r){let i=0;for(let n=t;n<t+r;n++)i=i*10+e[n]-48;return i}function pu(e,t){let r=t?14:12;if(e.length<r+1||!t&&e.length!==r+1)return Be("DER time requires the complete date, hours, minutes, seconds and uppercase Z");for(let f=0;f<r;f++)if(e[f]<48||e[f]>57)return Be("DER time must contain decimal date and time digits",f);if(e[e.length-1]!==90)return Be("DER time must end in uppercase Z",e.length-1);if(e.length!==r+1){if(e[r]!==46)return Be("DER fractional seconds require a decimal point",r);if(e.length===r+2)return Be("DER fractional seconds must contain digits",r);for(let f=r+1;f<e.length-1;f++)if(e[f]<48||e[f]>57)return Be("DER fractional seconds must contain decimal digits",f);if(e[e.length-2]===48)return Be("DER fractional seconds must omit trailing zeros",e.length-2)}let i=t?4:2,n=Vr(e,0,i);t||(n+=n<50?2e3:1900);let s=Vr(e,i,2),o=Vr(e,i+2,2),a=Vr(e,i+4,2),c=Vr(e,i+6,2),l=Vr(e,i+8,2);switch(Iu(n,s,o,a,c,l,t)){case"month":return Be("Time contains an invalid calendar month",i);case"day":return Be("Time contains an invalid calendar day",i+2);case"hour":return Be("Time contains an invalid hour",i+4);case"minute":return Be("Time contains an invalid minute",i+6);case"second":return Be("Time contains an invalid second",i+8)}}function wt(e,t,r){if(e===16||e===17)return uo(e);let i=xu(e,t);if(i)return i;switch(e){case 1:return r.length!==1||r[0]!==0&&r[0]!==255?{code:"INVALID_BOOLEAN",message:"DER BOOLEAN requires exactly one octet, either 00 or FF",contentOffset:0}:void 0;case 2:case 10:return mh(r);case 3:return gh(r);case 5:return r.length===0?void 0:{code:"INVALID_NULL",message:"NULL contents must be empty",contentOffset:0};case 6:case 13:return yh(r);case 12:return vh(r);case 18:case 19:case 22:case 26:return bh(e,r);case 23:return pu(r,!1);case 24:return pu(r,!0);case 28:return hu(r,4);case 30:return hu(r,2);case 4:case 20:case 21:case 25:case 27:return;default:return uo(e)}}function Bu(e,t){let r=Math.max(e.length,t.length);for(let i=0;i<r;i++){let n=(e[i]??0)-(t[i]??0);if(n!==0)return n}return 0}function Ah(e){for(let t=1;t<e.length;t++)if(Bu(e[t-1],e[t])>0)return{code:"SET_OF_ORDER",message:"SET OF elements are not in ascending DER encoding order",elementIndex:t}}function Sh(e,t){let r=(e[0]&192)-(t[0]&192);if(r!==0)return r;let i=(e[0]&31)!==31,n=(t[0]&31)!==31;if(i&&n)return(e[0]&31)-(t[0]&31);if(i!==n)return i?-1:1;if(e.length!==t.length)return e.length-t.length;for(let s=1;s<e.length;s++){let o=(e[s]&127)-(t[s]&127);if(o!==0)return o}return 0}function wh(e){for(let t=1;t<e.length;t++)if(Sh(e[t-1],e[t])>0)return{code:"SET_ORDER",message:"SET components are not in ascending tag order",elementIndex:t}}function _t(e,t){if(e?.encodingRules!=="DER")return"";let r=e.node;return e.diagnostic??={code:t.code,message:t.message,offset:r?.tlvOffset??e.baseOffset??0,depth:r?.depth??e.depth,...r&&t.contentOffset!==void 0?{byteOffset:r.contentOffset+t.contentOffset}:{}},t.message}var ku=class extends oe{static{this.NAME="BaseStringBlock"}getValue(){return this.valueBlock.value}setValue(e){this.valueBlock.value=e}constructor({value:e="",...t}={},r){super(t,r),e&&this.fromString(e)}fromBER(e,t,r,i){this.error="";let n=this.valueBlock.fromBER(e,t,this.lenBlock.isIndefiniteForm?r:this.lenBlock.length,i);if(n===-1)return this.error=this.valueBlock.error,n;let s=this.checkValue(this.valueBlock.valueHexView,i);return s?(this.error=s,-1):(this.fromBuffer(this.valueBlock.valueHexView),i?.encodingRules==="DER"&&this.error?-1:(this.idBlock.error.length||(this.blockLength+=this.idBlock.blockLength),this.lenBlock.error.length||(this.blockLength+=this.lenBlock.blockLength),this.valueBlock.error.length||(this.blockLength+=this.valueBlock.blockLength),n))}checkValue(e,t){if(t?.encodingRules==="DER"){let r=wt(this.idBlock.tagNumber,this.idBlock.isConstructed,e);if(r)return _t(t,r)}return""}onAsciiEncoding(){return`${this.constructor.NAME} : '${this.valueBlock.value}'`}},ho=class extends Je(me){static{this.NAME="PrimitiveValueBlock"}constructor({isHexOnly:e=!0,...t}={}){super(t),this.isHexOnly=e}},_h=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(ho.prototype),"toBER")?.value,Kr=class extends oe{static{E.Primitive=this}static{this.NAME="PRIMITIVE"}constructor(e={}){super(e,ho),this.idBlock.isConstructed=!1}},Nu;function Eh(e){Nu={Integer:e.Integer,Null:e.Null,Sequence:e.Sequence}}function Ch(e){let t=Object.getOwnPropertyDescriptor(e,"nodesCount"),r=Object.getOwnPropertyDescriptor(e,"maxNodes"),i=Object.getOwnPropertyDescriptor(e,"maxContentLength");return!t||!("value"in t)||t.writable!==!0||!r||!("value"in r)||!i||!("value"in i)?!1:typeof t.value=="number"&&Number.isSafeInteger(t.value)&&t.value>=0&&typeof r.value=="number"&&Number.isSafeInteger(r.value)&&r.value>=0&&typeof i.value=="number"&&Number.isSafeInteger(i.value)&&i.value>=0&&t.value<r.value}function Ih(e,t,r){let i=Object.getOwnPropertyDescriptor(e,t);return!!i&&"value"in i&&i.value===r}function xh(e,t,r,i){if(i.encodingRules==="DER"&&i.heuristic?.active)return;let n=Nu;if(!n)return;let s,o=0;try{if(Object.getPrototypeOf(e)!==Uint8Array.prototype||!Number.isSafeInteger(t)||t<0||!Number.isSafeInteger(r)||r<2||t>e.byteLength||r>e.byteLength-t)return;let l=e[t];if(l!==2&&l!==5&&l!==48||(o=e[t+1],o>=128||o>r-2)||l===5&&o!==0||!Ch(i)||o>Object.getOwnPropertyDescriptor(i,"maxContentLength").value)return;let f=l===2?"Integer":l===5?"Null":"Sequence";if(s=n[f],!Ih(E,f,s))return;let g=Object.getOwnPropertyDescriptor(Xi.prototype,"fromBER"),I=Object.getOwnPropertyDescriptor(Ji.prototype,"fromBER");if(!g||!("value"in g)||g.value!==Wd||!I||!("value"in I)||I.value!==Gd)return}catch{return}if(!s)return;let a=new s;a.idBlock.tagClass=1,a.idBlock.tagNumber=e[t]&31,a.idBlock.isConstructed=e[t]===48,a.idBlock.isHexOnly=!1,a.idBlock.blockLength=1,a.lenBlock.isIndefiniteForm=!1,a.lenBlock.longFormUsed=!1,a.lenBlock.length=o,a.lenBlock.blockLength=1,i.node&&(i.node.contentOffset=(i.baseOffset??0)+t+2),i.nodesCount+=1;let c=a.fromBER(e,t+2,o,i);return a.valueBeforeDecodeView=e.subarray(t,t+a.blockLength),{offset:c,result:a}}var Bh=100,kh=1e4,Nh=16777216,Oh="Maximum ASN.1 nesting depth exceeded",mu="Maximum ASN.1 node count exceeded",Rh="Maximum ASN.1 content length exceeded";function Et(e={}){if(e.encodingRules==="DER"&&e.requireFullInput===!1)throw new TypeError("DER requires full input consumption");return{depth:0,maxDepth:e.maxDepth??100,nodesCount:0,maxNodes:e.maxNodes??1e4,maxContentLength:e.maxContentLength??16777216,parseEmbedded:e.parseEmbedded??e.encodingRules!=="DER",...e.encodingRules?{encodingRules:e.encodingRules}:{}}}function Ph(e){let t=new oe({},me);return t.error=e,{offset:-1,result:t}}function Th(e){if(e.encodingRules==="DER"&&e.heuristic?.active){if(e.heuristic.nodesSpent>=e.heuristic.maxNodes)return e.resourceLimitExceeded=!0,mu;e.heuristic.nodesSpent+=1;return}if(e.nodesCount+=1,e.nodesCount>e.maxNodes)return e.resourceLimitExceeded=!0,mu}function Ou(e,t){if(e.encodingRules!=="DER"){let{baseOffset:l,resourceLimitExceeded:f}=e;try{return t()}finally{e.baseOffset=l,e.resourceLimitExceeded=f}}let r=e.heuristic??={nodesSpent:0,maxNodes:e.maxNodes,active:!1};if(r.nodesSpent>=r.maxNodes)return;let{node:i,diagnostic:n,depth:s,baseOffset:o,resourceLimitExceeded:a}=e,c=r.active;r.active=!0,e.diagnostic=void 0;try{return t()}finally{e.node=i,e.diagnostic=n,e.depth=s,e.baseOffset=o,e.resourceLimitExceeded=a,r.active=c}}function Dh(e,t){if(e>t.maxContentLength)return t.resourceLimitExceeded=!0,Rh}function hs(e,t,r,i){let n=i.depth+1;if(n>i.maxDepth)return i.resourceLimitExceeded=!0,Ph(Oh);i.depth=n;try{return Ru(e,t,r,i)}finally{i.depth-=1}}function jh(e,t){if(e instanceof t)return e;let r=new t;return r.idBlock=e.idBlock,r.lenBlock=e.lenBlock,r.warnings=e.warnings,r.valueBeforeDecodeView=e.valueBeforeDecodeView,r}function Ru(e,t=0,r=e.length,i=Et()){let n=i.node,s=i.encodingRules==="DER"||i.positions?{tlvOffset:(i.baseOffset??0)+t,contentOffset:(i.baseOffset??0)+t,depth:i.depth}:void 0;s&&(i.node=s);try{let o=Lh(e,t,r,i);return s&&i.positions?.set(o.result,s),o.offset===-1&&i.diagnostic?{...o,diagnostic:i.diagnostic}:o}finally{s&&(i.node=n)}}function Lh(e,t,r,i){let n=xh(e,t,r,i);if(n)return n;let s=t,o=new oe({},me);if(!Ee(o,e,t,r))return{offset:-1,result:o};if(Number.isInteger(t)&&Number.isInteger(r)?r===0:e.subarray(t,t+r).length===0)return o.error="Zero buffer length",{offset:-1,result:o};let a=Th(i);if(a)return o.error=a,{offset:-1,result:o};let c=o.idBlock.fromBER(e,t,r,i);if(o.idBlock.warnings.length&&o.warnings.push(...o.idBlock.warnings),c===-1)return o.error=o.idBlock.error,{offset:-1,result:o};if(t=c,r-=o.idBlock.blockLength,c=o.lenBlock.fromBER(e,t,r),o.lenBlock.warnings.length&&o.warnings.push(...o.lenBlock.warnings),c===-1)return o.error=o.lenBlock.error,{offset:-1,result:o};t=c,r-=o.lenBlock.blockLength,i.node&&(i.node.contentOffset=(i.baseOffset??0)+t);let l=o.lenBlock.isIndefiniteForm?r:o.lenBlock.length,f=Dh(l,i);if(f)return o.error=f,{offset:-1,result:o};if(i.encodingRules==="DER"){let I=s+o.idBlock.blockLength,W=ph(e.subarray(s,I),e.subarray(I,t))??(o.idBlock.tagClass===1?xu(o.idBlock.isHexOnly?Number.POSITIVE_INFINITY:o.idBlock.tagNumber,o.idBlock.isConstructed):void 0);if(W)return o.error=_t(i,W),{offset:-1,result:o};if(l>r)return o.error="End of input reached before message was fully decoded (inconsistent content length)",{offset:-1,result:o}}if(!o.idBlock.isConstructed&&o.lenBlock.isIndefiniteForm)return o.error="Indefinite length form used for primitive encoding form",{offset:-1,result:o};let g=oe;switch(o.idBlock.tagClass){case 1:if(o.idBlock.tagNumber>=37&&o.idBlock.isHexOnly===!1)return o.error="UNIVERSAL 37 and upper tags are reserved by ASN.1 standard",{offset:-1,result:o};switch(o.idBlock.tagNumber){case 0:if(o.idBlock.isConstructed&&o.lenBlock.length>0)return o.error="Type [UNIVERSAL 0] is reserved",{offset:-1,result:o};g=E.EndOfContent;break;case 1:g=E.Boolean;break;case 2:g=E.Integer;break;case 3:g=E.BitString;break;case 4:g=E.OctetString;break;case 5:g=E.Null;break;case 6:g=E.ObjectIdentifier;break;case 10:g=E.Enumerated;break;case 12:g=E.Utf8String;break;case 13:g=E.RelativeObjectIdentifier;break;case 14:g=E.TIME;break;case 15:return o.error="[UNIVERSAL 15] is reserved by ASN.1 standard",{offset:-1,result:o};case 16:g=E.Sequence;break;case 17:g=E.Set;break;case 18:g=E.NumericString;break;case 19:g=E.PrintableString;break;case 20:g=E.TeletexString;break;case 21:g=E.VideotexString;break;case 22:g=E.IA5String;break;case 23:g=E.UTCTime;break;case 24:g=E.GeneralizedTime;break;case 25:g=E.GraphicString;break;case 26:g=E.VisibleString;break;case 27:g=E.GeneralString;break;case 28:g=E.UniversalString;break;case 29:g=E.CharacterString;break;case 30:g=E.BmpString;break;case 31:g=E.DATE;break;case 32:g=E.TimeOfDay;break;case 33:g=E.DateTime;break;case 34:g=E.Duration;break;default:{let I=o.idBlock.isConstructed?new E.Constructed:new E.Primitive;I.idBlock=o.idBlock,I.lenBlock=o.lenBlock,I.warnings=o.warnings,o=I}}break;default:g=o.idBlock.isConstructed?E.Constructed:E.Primitive}return o=jh(o,g),c=o.fromBER(e,t,l,i),o.valueBeforeDecodeView=e.subarray(s,s+o.blockLength),{offset:c,result:o}}function Ze(e,t={}){return po(e,t,Et(t))}function po(e,t,r,i=!1){if(r.encodingRules==="DER"&&t.requireFullInput===!1)throw new TypeError("DER requires full input consumption");if(!e.byteLength){let a=new oe({},me);return a.error="Input buffer has zero length",{offset:-1,result:a}}let n=_(e),s=t.copyInput===!1?n:n.slice(),o=i?hs(s,0,s.byteLength,r):Ru(s,0,s.byteLength,r);if(o.offset!==-1&&(t.requireFullInput||r.encodingRules==="DER")&&o.offset!==s.byteLength){let a="Unexpected data after the first ASN.1 element",c={code:"TRAILING_DATA",message:a,offset:(r.baseOffset??0)+o.offset,depth:r.depth+(i?1:0)};return r.diagnostic=c,o.result.error=a,{offset:-1,result:o.result,diagnostic:c}}return o}function Vh(e,t){return e?1:t}var ut=class extends me{static{this.NAME="ConstructedValueBlock"}constructor({value:e=[],isIndefiniteForm:t=!1,...r}={}){super(r),this.value=e,this.isIndefiniteForm=t}fromBER(e,t,r,i){let n=_(e),s=i??Et();if(!Ee(this,n,t,r))return-1;if(this.valueBeforeDecodeView=n.subarray(t,t+r),this.valueBeforeDecodeView.length===0)return this.warnings.push("Zero buffer length"),t;let o=t;for(;Vh(this.isIndefiniteForm,r)>0;){let a=hs(n,o,r,s);if(a.offset===-1)return this.error=a.result.error,this.warnings.push(...a.result.warnings),-1;if(o=a.offset,this.blockLength+=a.result.blockLength,r-=a.result.blockLength,this.value.push(a.result),this.isIndefiniteForm&&a.result.constructor.NAME==="EndOfContent")break}return this.isIndefiniteForm&&(this.value[this.value.length-1].constructor.NAME==="EndOfContent"?this.value.pop():this.warnings.push("No EndOfContent block encoded")),o}toBER(e,t){let r=t||new $r;for(let i=0;i<this.value.length;i++)this.value[i].toBER(e,r);return t?He:r.final()}toJSON(){let e={...super.toJSON(),isIndefiniteForm:this.isIndefiniteForm,value:[]};for(let t of this.value)e.value.push(t.toJSON());return e}},Mh=ut.prototype.toBER,le=class extends oe{static{E.Constructed=this}static{this.NAME="CONSTRUCTED"}constructor(e={}){super(e,ut),this.idBlock.isConstructed=!0}fromBER(e,t,r,i){this.valueBlock.isIndefiniteForm=this.lenBlock.isIndefiniteForm;let n=this.valueBlock.fromBER(e,t,this.lenBlock.isIndefiniteForm?r:this.lenBlock.length,i);return n===-1?(this.error=this.valueBlock.error,n):(this.idBlock.error.length||(this.blockLength+=this.idBlock.blockLength),this.lenBlock.error.length||(this.blockLength+=this.lenBlock.blockLength),this.valueBlock.error.length||(this.blockLength+=this.valueBlock.blockLength),n)}onAsciiEncoding(){let e=[];for(let r of this.valueBlock.value)e.push(r.toString("ascii").split(`
`).map(i=>`  ${i}`).join(`
`));let t=this.idBlock.tagClass===3?`[${this.idBlock.tagNumber}]`:this.constructor.NAME;return e.length?`${t} :
${e.join(`
`)}`:`${t} :`}},Hh=class extends me{static{this.override="EndOfContentValueBlock"}fromBER(e,t,r){return t}toBER(e){return He}},Uh=class extends oe{static{E.EndOfContent=this}static{this.NAME=Vd}constructor(e={}){super(e,Hh),this.idBlock.tagClass=1,this.idBlock.tagNumber=0}},Ct=class extends oe{static{E.Null=this}static{this.NAME="NULL"}constructor(e={}){super(e,me),this.idBlock.tagClass=1,this.idBlock.tagNumber=5}fromBER(e,t,r,i){if(i?.encodingRules==="DER"){let n=_(e);if(!Ee(this,n,t,r))return-1;let s=wt(5,!1,n.subarray(t,t+r));if(s)return this.error=_t(i,s),-1}return this.lenBlock.length>0&&this.warnings.push("Non-zero length of value block for Null type"),this.idBlock.error.length||(this.blockLength+=this.idBlock.blockLength),this.lenBlock.error.length||(this.blockLength+=this.lenBlock.blockLength),this.blockLength+=r,t+r>e.byteLength?(this.error="End of input reached before message was fully decoded (inconsistent offset and length values)",-1):t+r}toBER(e,t){let r=new ArrayBuffer(2);if(!e){let i=new Uint8Array(r);i[0]=5,i[1]=0}return t&&t.write(r),r}onAsciiEncoding(){return`${this.constructor.NAME}`}},$h=class extends Je(me){static{this.NAME="BooleanValueBlock"}get value(){for(let e of this.valueHexView)if(e>0)return!0;return!1}set value(e){this.valueHexView[0]=e?255:0}constructor({value:e,...t}={}){super(t),t.valueHex?this.valueHexView=_(t.valueHex):this.valueHexView=new Uint8Array(1),e&&(this.value=e)}fromBER(e,t,r,i){let n=_(e);if(!Ee(this,n,t,r))return-1;if(this.valueHexView=n.subarray(t,t+r),i?.encodingRules==="DER"){let s=wt(1,!1,this.valueHexView);if(s)return this.error=_t(i,s),-1}return r>1&&this.warnings.push("Boolean value encoded in more then 1 octet"),this.isHexOnly=!0,r>1&&!rr.isMinimal(this.valueHexView)&&this.warnings.push("Needlessly long format"),this.blockLength=r,t+r}toBER(){return this.valueHexView.slice().buffer}toJSON(){return{...super.toJSON(),value:this.value}}},mo=class extends oe{static{E.Boolean=this}getValue(){return this.valueBlock.value}setValue(e){this.valueBlock.value=e}static{this.NAME="BOOLEAN"}constructor(e={}){super(e,$h),this.idBlock.tagClass=1,this.idBlock.tagNumber=1}onAsciiEncoding(){return`${this.constructor.NAME} : ${this.getValue()}`}},go=class extends Je(ut){static{this.NAME="OctetStringValueBlock"}constructor({isConstructed:e=!1,...t}={}){super(t),this.isConstructed=e}fromBER(e,t,r,i){let n=0;if(this.isConstructed){if(this.isHexOnly=!1,n=ut.prototype.fromBER.call(this,e,t,r,i),n===-1)return n;for(let s=0;s<this.value.length;s++){let o=this.value[s].constructor.NAME;if(o==="EndOfContent"){if(this.isIndefiniteForm)break;return this.error="EndOfContent is unexpected, OCTET STRING may consists of OCTET STRINGs only",-1}if(o!=="OCTET STRING")return this.error="OCTET STRING may consists of OCTET STRINGs only",-1}}else this.isHexOnly=!0,n=super.fromBER(e,t,r),this.blockLength=r;return n}toBER(e,t){return this.isConstructed?ut.prototype.toBER.call(this,e,t):e?new ArrayBuffer(this.valueHexView.byteLength):this.valueHexView.slice().buffer}toJSON(){return{...super.toJSON(),isConstructed:this.isConstructed}}},Wh=go.prototype.toBER,It=class Pu extends oe{static{E.OctetString=this}static{this.NAME=Md}constructor({idBlock:t={},lenBlock:r={},...i}={}){i.isConstructed??=!!i.value?.length,super({idBlock:{isConstructed:i.isConstructed,...t},lenBlock:{...r,isIndefiniteForm:!!i.isIndefiniteForm},...i},go),this.idBlock.tagClass=1,this.idBlock.tagNumber=4}fromBER(t,r,i,n){if(this.valueBlock.isConstructed=this.idBlock.isConstructed,this.valueBlock.isIndefiniteForm=this.lenBlock.isIndefiniteForm,i===0)return this.idBlock.error.length===0&&(this.blockLength+=this.idBlock.blockLength),this.lenBlock.error.length===0&&(this.blockLength+=this.lenBlock.blockLength),r;if(!this.valueBlock.isConstructed&&n?.parseEmbedded!==!1){let s=(t instanceof ArrayBuffer?new Uint8Array(t):t).subarray(r,r+i);try{if(s.byteLength){let o=n??Et(),a=Ou(o,()=>(o.baseOffset=o.node?.contentOffset??(o.baseOffset??0)+r,hs(s,0,s.byteLength,o)));a&&a.offset!==-1&&a.offset===i&&(this.valueBlock.value=[a.result])}}catch{}}return super.fromBER(t,r,i,n)}onAsciiEncoding(){return this.valueBlock.isConstructed||this.valueBlock.value&&this.valueBlock.value.length?le.prototype.onAsciiEncoding.call(this):`${this.constructor.NAME} : ${O.encode(this.valueBlock.valueHexView)}`}getValue(){if(!this.idBlock.isConstructed)return this.valueBlock.valueHexView.slice().buffer;let t=[];for(let r of this.valueBlock.value)r instanceof Pu&&t.push(r.valueBlock.valueHexView);return qi(t)}},yo=class extends Je(ut){static{this.NAME="BitStringValueBlock"}constructor({unusedBits:e=0,isConstructed:t=!1,...r}={}){super(r),this.unusedBits=e,this.isConstructed=t,this.blockLength=this.valueHexView.byteLength}fromBER(e,t,r,i){if(i?.encodingRules==="DER"){let a=_(e);if(!Ee(this,a,t,r))return-1;let c=wt(3,this.isConstructed,a.subarray(t,t+r));if(c)return this.error=_t(i,c),-1}if(!r)return t;let n=-1;if(this.isConstructed){if(n=ut.prototype.fromBER.call(this,e,t,r,i),n===-1)return n;for(let a of this.value){let c=a.constructor.NAME;if(c==="EndOfContent"){if(this.isIndefiniteForm)break;return this.error="EndOfContent is unexpected, BIT STRING may consists of BIT STRINGs only",-1}if(c!=="BIT STRING")return this.error="BIT STRING may consists of BIT STRINGs only",-1;let l=a.valueBlock;if(this.unusedBits>0&&l.unusedBits>0)return this.error='Using of "unused bits" inside constructive BIT STRING allowed for least one only',-1;this.unusedBits=l.unusedBits}return n}let s=_(e);if(!Ee(this,s,t,r))return-1;let o=s.subarray(t,t+r);if(this.unusedBits=o[0],this.unusedBits>7)return this.error="Unused bits for BitString must be in range 0-7",-1;if(!this.unusedBits&&i?.parseEmbedded!==!1){let a=o.subarray(1);try{if(a.byteLength){let c=i??Et(),l=Ou(c,()=>(c.baseOffset=(c.node?.contentOffset??(c.baseOffset??0)+t)+1,hs(a,0,a.byteLength,c)));l&&l.offset!==-1&&l.offset===r-1&&(this.value=[l.result])}}catch{}}return this.valueHexView=o.subarray(1),this.blockLength=o.length,t+r}toBER(e,t){if(this.isConstructed)return ut.prototype.toBER.call(this,e,t);if(e)return new ArrayBuffer(this.valueHexView.byteLength+1);if(!this.valueHexView.byteLength){let i=new Uint8Array(1);return i[0]=0,i.buffer}let r=new Uint8Array(this.valueHexView.length+1);return r[0]=this.unusedBits,r.set(this.valueHexView,1),r.buffer}toJSON(){return{...super.toJSON(),unusedBits:this.unusedBits,isConstructed:this.isConstructed}}},Kh=yo.prototype.toBER,xt=class extends oe{static{E.BitString=this}static{this.NAME=Hd}constructor({idBlock:e={},lenBlock:t={},...r}={}){r.isConstructed??=!!r.value?.length,super({idBlock:{isConstructed:r.isConstructed,...e},lenBlock:{...t,isIndefiniteForm:!!r.isIndefiniteForm},...r},yo),this.idBlock.tagClass=1,this.idBlock.tagNumber=3}fromBER(e,t,r,i){return this.valueBlock.isConstructed=this.idBlock.isConstructed,this.valueBlock.isIndefiniteForm=this.lenBlock.isIndefiniteForm,super.fromBER(e,t,r,i)}onAsciiEncoding(){if(this.valueBlock.isConstructed||this.valueBlock.value&&this.valueBlock.value.length)return le.prototype.onAsciiEncoding.call(this);{let e=[],t=this.valueBlock.valueHexView;for(let i of t)e.push(i.toString(2).padStart(8,"0"));let r=e.join("");return`${this.constructor.NAME} : ${r.substring(0,r.length-this.valueBlock.unusedBits)}`}}},ps=class extends Je(me){setValueHex(){this.valueHexView.length>=4?(this.warnings.push("Too big Integer for decoding, hex only"),this.isHexOnly=!0,this._valueDec=0):(this.isHexOnly=!1,this.valueHexView.length>0&&(rr.isMinimal(this.valueHexView)||this.warnings.push("Needlessly long format"),this._valueDec=rr.decode(this.valueHexView)))}static{this.NAME="IntegerValueBlock"}static{Object.defineProperty(this.prototype,"valueHex",{set:function(e){this.valueHexView=new Uint8Array(e),this.setValueHex()},get:function(){return this.valueHexView.slice().buffer}})}constructor({value:e,...t}={}){super(t),this._valueDec=0,t.valueHex&&this.setValueHex(),e!==void 0&&(this.valueDec=e)}set valueDec(e){if(!Number.isInteger(e))throw new RangeError(`Integer value must be an integer, got ${e}`);this.valueHexView=rr.encode(BigInt(e)),this.isHexOnly=!1,this._valueDec=e}get valueDec(){return this._valueDec}fromDER(e,t,r,i=0){let n=this.fromBER(e,t,r);if(n===-1)return n;let s=this.valueHexView;return s[0]===0&&(s[1]&128)!==0?this.valueHexView=s.subarray(1):i!==0&&s.length<i&&(i-s.length>1&&(i=s.length+1),this.valueHexView=s.subarray(i-s.length)),n}toDER(e=!1){let t=this.valueHexView;switch(!0){case(t[0]&128)!==0:{let r=new Uint8Array(this.valueHexView.length+1);r[0]=0,r.set(t,1),this.valueHexView=r}break;case(t[0]===0&&(t[1]&128)===0):this.valueHexView=this.valueHexView.subarray(1)}return this.toBER(e)}fromBER(e,t,r,i){let n=super.fromBER(e,t,r,i);if(n===-1)return n;if(i?.encodingRules==="DER"){let s=wt(2,!1,this.valueHexView);if(s)return this.error=_t(i,s),-1}return this.setValueHex(),n}toBER(e){return e?new ArrayBuffer(this.valueHexView.length):this.valueHexView.slice().buffer}toJSON(){return{...super.toJSON(),valueDec:this.valueDec}}toString(){return bu(this.valueHexView).toString(10)}},Gh=ps.prototype.toBER,qh=ps.prototype.toString,lt=class ls extends oe{static{E.Integer=this}static{this.NAME="INTEGER"}constructor(t={}){super(t,ps),this.idBlock.tagClass=1,this.idBlock.tagNumber=2}toBigInt(){let t=this.valueBlock,r=t.toString;return r===qh?bu(t.valueHexView):BigInt(Reflect.apply(r,t,[]))}static fromBigInt(t){return new ls({valueHex:Ud(BigInt(t))})}convertToDER(){let t=new ls({valueHex:this.valueBlock.valueHexView});return t.valueBlock.toDER(),t}convertFromDER(){return new ls({valueHex:this.valueBlock.valueHexView[0]===0?this.valueBlock.valueHexView.subarray(1):this.valueBlock.valueHexView})}onAsciiEncoding(){return`${this.constructor.NAME} : ${this.valueBlock.toString()}`}},vo=class extends lt{static{E.Enumerated=this}static{this.NAME="ENUMERATED"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=10}},bo=BigInt(Number.MAX_SAFE_INTEGER),Fh=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),Symbol.toStringTag).get;function fs(e){e.value=[],e.error="",e.warnings=[],e.blockLength=0,e.valueBeforeDecodeView=Wr}function At(e){e.error=e.idBlock.error||e.lenBlock.error||e.valueBlock.error}function Hr(e,t){if(e.error=t,e.strict)throw new Error(t)}function Tu(e){if(e.strict){let t=e.error||zh(e.value);t&&Hr(e,t)}}function zh(e){if(!Array.isArray(e)||!e.length)return"OID value is empty";for(let t of e){if(!t||typeof t.isHexOnly!="boolean")return"Invalid SID";if(t.error)return t.error;if(!t.isHexOnly){if(!Number.isSafeInteger(t.valueDec)||t.valueDec<0)return"SID value must be a non-negative safe integer";continue}let r=t.valueHexView;if(Fh.call(r)!=="Uint8Array"||!r.length||t.blockLength!==r.length)return"Invalid hex-only SID length";if(r.length>1&&r[0]===0)return"Non-minimal hex-only SID encoding";for(let i of r)if(i>127)return"Invalid base-128 SID digit"}return""}function Du(e){let t=[];for(let r of e.split(".")){let i=r.trim();if(!/^(?:\+?[0-9]+|-0+)$/.test(i))return;t.push(BigInt(i))}return t}function ms(e){if(!e.isHexOnly)return e.valueDec;let t=e.valueHexView;if(!t.length)return 0n;let r=new Uint8Array(Math.ceil(t.length*7/8)),i=r.length*8-t.length*7,n=0,s=0;for(let o of t){if(o>127)throw new RangeError("Invalid base-128 SID digit");n=n<<7|o,i+=7,i>=8&&(i-=8,r[s++]=n>>i,n&=(1<<i)-1)}return BigInt(`0x${O.encode(r)}`)}function ju(e,t){let r=ds(t);if(e.valueDec=-1,e.isHexOnly=!1,e.valueHexView=r??Wr,e.blockLength=r?.length??0,e.error="",e.warnings=[],!r){e.error="Error during encoding SID value";return}t<=bo?e.valueDec=Number(t):(e.isHexOnly=!0,e.warnings.push("Too big SID for decoding, hex only"))}var gu=class extends Je(me){static{this.NAME="sidBlock"}constructor({valueDec:e=-1,isFirstSid:t=!1,...r}={}){super(r),this.valueDec=e,this.isFirstSid=t}fromBER(e,t,r){if(!r)return t;let i=_(e);if(!Ee(this,i,t,r))return-1;let n=i.subarray(t,t+r);if(this.blockLength===0&&Number.isInteger(t)&&Number.isInteger(r)){let o=0;for(;o<r;){let a=n[o];if(o++,(a&128)===0)break}this.blockLength=o,this.valueHexView=new Uint8Array(o);for(let a=0;a<o;a++)this.valueHexView[a]=n[a]&127}else{this.valueHexView=new Uint8Array(r);for(let a=0;a<r&&(this.valueHexView[a]=n[a]&127,this.blockLength++,(n[a]&128)!==0);a++);let o=new Uint8Array(this.blockLength);for(let a=0;a<this.blockLength;a++)o[a]=this.valueHexView[a];this.valueHexView=o}if((n[this.blockLength-1]&128)!==0)return this.error="End of input reached before message was fully decoded",-1;this.blockLength>1&&this.valueHexView[0]===0&&this.warnings.push("Needlessly long format of SID encoding");let s=this.blockLength<=8?lo(this.valueHexView):void 0;return s!==void 0?this.valueDec=s:(this.isHexOnly=!0,this.warnings.push("Too big SID for decoding, hex only")),t+this.blockLength}set valueBigInt(e){ju(this,BigInt(e))}toBER(e){if(this.isHexOnly){if(e)return new ArrayBuffer(this.valueHexView.byteLength);let i=this.valueHexView,n=new Uint8Array(this.blockLength);for(let s=0;s<this.blockLength-1;s++)n[s]=i[s]|128;return n[this.blockLength-1]=i[this.blockLength-1],R(n)}let t=ds(this.valueDec);if(!t)return this.error="Error during encoding SID value",He;let r=new Uint8Array(t.byteLength);if(!e){let i=t.byteLength-1;for(let n=0;n<i;n++)r[n]=t[n]|128;r[i]=t[i]}return R(r)}toString(){let e=ms(this);return this.isFirstSid?typeof e=="bigint"?e<40n?`0.${e}`:e<80n?`1.${e-40n}`:`2.${e-80n}`:e<40?`0.${e}`:e<80?`1.${e-40}`:`2.${e-80}`:e.toString()}toJSON(){return{...super.toJSON(),valueDec:this.valueDec,isFirstSid:this.isFirstSid}}},Xh=class extends me{static{this.NAME="ObjectIdentifierValueBlock"}constructor({value:e,strict:t=!1,...r}={}){super(r),this.value=[],this.strict=t,e!=null&&(t||e!=="")&&this.fromString(e)}fromBER(e,t,r,i){if(fs(this),i?.encodingRules==="DER"){let s=_(e);if(!Ee(this,s,t,r))return-1;let o=wt(6,!1,s.subarray(t,t+r));if(o)return this.error=_t(i,o),-1}let n=t;for(;r>0;){let s=new gu;if(n=s.fromBER(e,n,r),n===-1)return this.value=[],this.blockLength=0,this.error=s.error,n;this.value.length===0&&(s.isFirstSid=!0),this.blockLength+=s.blockLength,r-=s.blockLength,this.value.push(s)}return n}toBER(e){Tu(this);let t=[];for(let r=0;r<this.value.length;r++){let i=this.value[r].toBER(e);if(i.byteLength===0)return Hr(this,this.value[r].error||(this.strict?"Error during encoding SID value":"")),He;t.push(i)}return qi(t)}fromString(e){fs(this);let t=Du(e);if(!t||t.length<2){Hr(this,"Object identifier must contain at least two non-negative decimal components");return}let[r,i]=t;if(r>2n||r<2n&&i>39n){Hr(this,"Invalid first two object identifier components");return}let n=[r*40n+i,...t.slice(2)];this.value=n.map((s,o)=>{let a=new gu({isFirstSid:o===0});return s<=bo?a.valueDec=Number(s):a.valueBigInt=s,a})}toString(){return this.value.map((e,t)=>{let r=ms(e);return t!==0?r.toString():typeof r=="bigint"?r<40n?`0.${r}`:r<80n?`1.${r-40n}`:`2.${r-80n}`:r<40?`0.${r}`:r<80?`1.${r-40}`:`2.${r-80}`}).join(".")}toJSON(){let e={...super.toJSON(),value:this.toString(),sidArray:[]};for(let t=0;t<this.value.length;t++)e.sidArray.push(this.value[t].toJSON());return e}},Ao=class extends oe{static{E.ObjectIdentifier=this}static{this.NAME="OBJECT IDENTIFIER"}get strict(){return this.valueBlock.strict}set strict(e){this.valueBlock.strict=e}getValue(){return this.valueBlock.toString()}setValue(e){try{this.valueBlock.fromString(e)}finally{At(this)}}constructor(e={}){super(e,Xh),this.idBlock.tagClass=1,this.idBlock.tagNumber=6,At(this)}fromBER(e,t,r,i){this.blockLength=0;try{return super.fromBER(e,t,r,i)}finally{At(this)}}toBER(e,t){try{return super.toBER(e,t)}finally{At(this)}}onAsciiEncoding(){return`${this.constructor.NAME} : ${this.valueBlock.toString()||"empty"}`}toJSON(){return{...super.toJSON(),value:this.getValue()}}},yu=class extends Je(zi){static{this.NAME="relativeSidBlock"}constructor({valueDec:e=0,...t}={}){super(t),this.valueDec=e}fromBER(e,t,r){if(r===0)return t;let i=_(e);if(!Ee(this,i,t,r))return-1;let n=i.subarray(t,t+r);if(this.blockLength===0&&Number.isInteger(t)&&Number.isInteger(r)){let o=0;for(;o<r;){let a=n[o];if(o++,(a&128)===0)break}this.blockLength=o,this.valueHexView=new Uint8Array(o);for(let a=0;a<o;a++)this.valueHexView[a]=n[a]&127}else{this.valueHexView=new Uint8Array(r);for(let a=0;a<r&&(this.valueHexView[a]=n[a]&127,this.blockLength++,(n[a]&128)!==0);a++);let o=new Uint8Array(this.blockLength);for(let a=0;a<this.blockLength;a++)o[a]=this.valueHexView[a];this.valueHexView=o}if((n[this.blockLength-1]&128)!==0)return this.error="End of input reached before message was fully decoded",-1;this.blockLength>1&&this.valueHexView[0]===0&&this.warnings.push("Needlessly long format of SID encoding");let s=this.blockLength<=8?lo(this.valueHexView):void 0;return s!==void 0?this.valueDec=s:(this.isHexOnly=!0,this.warnings.push("Too big SID for decoding, hex only")),t+this.blockLength}toBER(e){if(this.isHexOnly){if(e)return new ArrayBuffer(this.valueHexView.byteLength);let i=this.valueHexView,n=new Uint8Array(this.blockLength);for(let s=0;s<this.blockLength-1;s++)n[s]=i[s]|128;return n[this.blockLength-1]=i[this.blockLength-1],n.buffer}let t=ds(this.valueDec);if(!t)return this.error="Error during encoding SID value",He;let r=new Uint8Array(t.byteLength);if(!e){let i=t.byteLength-1;for(let n=0;n<i;n++)r[n]=t[n]|128;r[i]=t[i]}return r.buffer}toString(){return ms(this).toString()}toJSON(){return{...super.toJSON(),valueDec:this.valueDec}}},Jh=class extends me{static{this.NAME="RelativeObjectIdentifierValueBlock"}constructor({value:e,strict:t=!1,...r}={}){super(r),this.value=[],this.strict=t,e!=null&&(t||e!=="")&&this.fromString(e)}fromBER(e,t,r,i){if(fs(this),i?.encodingRules==="DER"){let s=_(e);if(!Ee(this,s,t,r))return-1;let o=wt(13,!1,s.subarray(t,t+r));if(o)return this.error=_t(i,o),-1}let n=t;for(;r>0;){let s=new yu;if(n=s.fromBER(e,n,r),n===-1)return this.value=[],this.blockLength=0,this.error=s.error,n;this.blockLength+=s.blockLength,r-=s.blockLength,this.value.push(s)}return n}toBER(e,t){Tu(this);let r=[];for(let i=0;i<this.value.length;i++){let n=this.value[i].toBER(e);if(n.byteLength===0)return Hr(this,this.value[i].error||(this.strict?"Error during encoding SID value":"")),He;r.push(n)}return qi(r)}fromString(e){fs(this);let t=Du(e);return t?(this.value=t.map(r=>{let i=new yu;return r<=bo?i.valueDec=Number(r):ju(i,r),i}),!0):(Hr(this,"Relative object identifier must contain non-negative decimal components"),!1)}toString(){return this.value.map(e=>ms(e).toString()).join(".")}toJSON(){let e={...super.toJSON(),value:this.toString(),sidArray:[]};for(let t=0;t<this.value.length;t++)e.sidArray.push(this.value[t].toJSON());return e}},So=class extends oe{static{E.RelativeObjectIdentifier=this}get strict(){return this.valueBlock.strict}set strict(e){this.valueBlock.strict=e}getValue(){return this.valueBlock.toString()}setValue(e){try{this.valueBlock.fromString(e)}finally{At(this)}}static{this.NAME="RelativeObjectIdentifier"}constructor(e={}){super(e,Jh),this.idBlock.tagClass=1,this.idBlock.tagNumber=13,At(this)}fromBER(e,t,r,i){this.blockLength=0;try{return super.fromBER(e,t,r,i)}finally{At(this)}}toBER(e,t){try{return super.toBER(e,t)}finally{At(this)}}onAsciiEncoding(){return`${this.constructor.NAME} : ${this.valueBlock.toString()||"empty"}`}toJSON(){return{...super.toJSON(),value:this.getValue()}}},be=class extends le{static{E.Sequence=this}static{this.NAME="SEQUENCE"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=16}},ke=class extends le{static{E.Set=this}static{this.NAME="SET"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=17}},Zh=class extends Je(me){static{this.NAME="StringValueBlock"}constructor({...e}={}){super(e),this.isHexOnly=!0,this.value=""}toJSON(){return{...super.toJSON(),value:this.value}}},Yh=class extends Zh{static{this.NAME="SimpleStringValueBlock"}};function Lu(e){if(e.length<=8192)return String.fromCharCode.apply(null,e);let r=[];for(let i=0;i<e.length;i+=8192)r.push(String.fromCharCode.apply(null,e.subarray(i,i+8192)));return r.join("")}var Ne=class extends ku{static{this.NAME="SIMPLE STRING"}constructor({...e}={}){super(e,Yh)}fromBuffer(e){this.valueBlock.value=Lu(_(e))}fromString(e){let t=e.length,r=this.valueBlock.valueHexView=new Uint8Array(t);for(let i=0;i<t;i++)r[i]=e.charCodeAt(i);this.valueBlock.value=e}},Qh=new TextDecoder("utf-8",{fatal:!0,ignoreBOM:!0}),ep=/\p{Cs}/u,tp=class extends Ne{static{this.NAME="Utf8StringValueBlock"}fromBuffer(e){this.valueBlock.valueHexView=_(e);try{this.valueBlock.value=Qh.decode(this.valueBlock.valueHexView)}catch(t){this.warnings.push(`Error during "decodeURIComponent": ${t}, using raw string`),this.valueBlock.value=Dr.encode(e)}}fromString(e){if(ep.test(e))throw new TypeError("The string contains lone surrogates and cannot be encoded as UTF-8");this.valueBlock.valueHexView=Lr.encode(e),this.valueBlock.value=e}},Bt=class extends tp{static{E.Utf8String=this}static{this.NAME="UTF8String"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=12}},rp=class extends Ne{static{this.NAME="BmpStringValueBlock"}checkValue(e,t){if(t?.encodingRules==="DER"){let r=super.checkValue(e,t);if(r)return r}return e.length%2!==0?"BMPString value length must be a multiple of 2":""}fromBuffer(e){this.valueBlock.value=Wi.decode(e),this.valueBlock.valueHexView=_(e)}fromString(e){this.valueBlock.value=e,this.valueBlock.valueHexView=Wi.encode(e)}},wo=class extends rp{static{E.BmpString=this}static{this.NAME="BMPString"}constructor({...e}={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=30}},ip=1114111,vu=65533,np=class extends Ne{static{this.NAME="UniversalStringValueBlock"}checkValue(e,t){if(t?.encodingRules==="DER"){let r=super.checkValue(e,t);if(r)return r}return e.length%4!==0?"UniversalString value length must be a multiple of 4":""}fromBuffer(e){let t=_(e),r=new DataView(t.buffer,t.byteOffset,t.byteLength),i=t.length>>2,n=[];for(let o=0;o<i;o++){let a=r.getUint32(o*4);if(a>ip)this.warnings.push(`Code point 0x${a.toString(16)} is outside the Unicode range, using U+FFFD`),n.push(vu);else if(a>=55296&&a<=57343){let c=o+1<i?r.getUint32((o+1)*4):0;a<=56319&&c>=56320&&c<=57343?(n.push(65536+(a-55296<<10)+(c-56320)),o++):(this.warnings.push(`Code point 0x${a.toString(16)} is a lone surrogate, using U+FFFD`),n.push(vu))}else n.push(a)}let s="";for(let o=0;o<n.length;o+=8192)s+=String.fromCodePoint(...n.slice(o,o+8192));this.valueBlock.value=s}fromString(e){let t=Array.from(e,i=>i.codePointAt(0)),r=this.valueBlock.valueHexView=new Uint8Array(t.length*4);for(let i=0;i<t.length;i++)r.set(bt.encode(t[i],{length:4}),i*4);this.valueBlock.value=e}},_o=class extends np{static{E.UniversalString=this}static{this.NAME="UniversalString"}constructor({...e}={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=28}},Eo=class extends Ne{static{E.NumericString=this}static{this.NAME="NumericString"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=18}},Co=class extends Ne{static{E.PrintableString=this}static{this.NAME="PrintableString"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=19}},Io=class extends Ne{static{E.TeletexString=this}static{this.NAME="TeletexString"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=20}},xo=class extends Ne{static{E.VideotexString=this}static{this.NAME="VideotexString"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=21}},Bo=class extends Ne{static{E.IA5String=this}static{this.NAME="IA5String"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=22}},ko=class extends Ne{static{E.GraphicString=this}static{this.NAME="GraphicString"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=25}},gs=class extends Ne{static{E.VisibleString=this}static{this.NAME="VisibleString"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=26}},No=class extends Ne{static{E.GeneralString=this}static{this.NAME="GeneralString"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=27}},Oo=class extends Ne{static{E.CharacterString=this}static{this.NAME="CharacterString"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=29}},ys=class extends gs{static{E.UTCTime=this}static{this.NAME="UTCTime"}constructor({value:e,valueDate:t,...r}={}){if(super(r),this.year=0,this.month=0,this.day=0,this.hour=0,this.minute=0,this.second=0,e){this.fromString(e),this.valueBlock.valueHexView=new Uint8Array(e.length);for(let i=0;i<e.length;i++)this.valueBlock.valueHexView[i]=e.charCodeAt(i)}t&&(this.fromDate(t),this.valueBlock.valueHexView=new Uint8Array(this.toBuffer())),this.idBlock.tagClass=1,this.idBlock.tagNumber=23}fromBuffer(e){this.fromString(Lu(_(e)))}toBuffer(){this.checkYear();let e=this.toString(),t=new ArrayBuffer(e.length),r=new Uint8Array(t);for(let i=0;i<e.length;i++)r[i]=e.charCodeAt(i);return t}checkYear(){if(!(this.year>=1950&&this.year<=2049))throw new RangeError(`UTCTime year must be between 1950 and 2049, got ${this.year}; use GeneralizedTime instead`)}fromDate(e){this.year=e.getUTCFullYear(),this.month=e.getUTCMonth()+1,this.day=e.getUTCDate(),this.hour=e.getUTCHours(),this.minute=e.getUTCMinutes(),this.second=e.getUTCSeconds()}toDate(){return new Date(Date.UTC(this.year,this.month-1,this.day,this.hour,this.minute,this.second))}fromString(e){let t=/(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z/i.exec(e),r=t??/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|([+-])(\d{2})(\d{2}))$/i.exec(e);if(r===null){this.error="Wrong input string for conversion";return}let i=parseInt(r[9]??"0",10),n=parseInt(r[10]??"0",10);if(i>23||n>59){this.error="Wrong input string for conversion";return}let s=parseInt(r[1],10),o=s>=50?1900+s:2e3+s,a=parseInt(r[2],10),c=parseInt(r[3],10),l=parseInt(r[4],10),f=parseInt(r[5],10),g=parseInt(r[6]??"0",10);if(!t&&Iu(o,a,c,l,f,g)){this.error="Wrong input string for conversion";return}if(this.year=o,this.month=a,this.day=c,this.hour=l,this.minute=f,this.second=g,r[8]){let I=(i*60+n)*(r[8]==="+"?1:-1);this.fromDate(new Date(Date.UTC(this.year,this.month-1,this.day,this.hour,this.minute-I,this.second)))}this.error=""}toString(e="iso"){if(e==="iso"){let t=Array.from({length:7});return t[0]=String(this.year%100).padStart(2,"0"),t[1]=String(this.month).padStart(2,"0"),t[2]=String(this.day).padStart(2,"0"),t[3]=String(this.hour).padStart(2,"0"),t[4]=String(this.minute).padStart(2,"0"),t[5]=String(this.second).padStart(2,"0"),t[6]="Z",t.join("")}return super.toString(e)}onAsciiEncoding(){return`${this.constructor.NAME} : ${this.toDate().toISOString()}`}toJSON(){return{...super.toJSON(),year:this.year,month:this.month,day:this.day,hour:this.hour,minute:this.minute,second:this.second}}},Ro=class extends ys{static{E.GeneralizedTime=this}static{this.NAME="GeneralizedTime"}constructor(e={}){super(e),this.millisecond??=0,this.idBlock.tagClass=1,this.idBlock.tagNumber=24}checkYear(){}fromDate(e){super.fromDate(e),this.millisecond=e.getUTCMilliseconds()}toDate(){let e=Date.UTC(this.year,this.month-1,this.day,this.hour,this.minute,this.second,this.millisecond);return new Date(e)}fromString(e){let t=!1,r="",i="",n=0,s,o=0,a=0;if(e[e.length-1]==="Z")r=e.substring(0,e.length-1),t=!0;else{let f=new Number(e[e.length-1]);if(isNaN(f.valueOf()))throw new Error("Wrong input string for conversion");r=e}if(t){if(r.indexOf("+")!==-1)throw new Error("Wrong input string for conversion");if(r.indexOf("-")!==-1)throw new Error("Wrong input string for conversion")}else{let f=1,g=r.indexOf("+"),I="";if(g===-1&&(g=r.indexOf("-"),f=-1),g!==-1){if(I=r.substring(g+1),r=r.substring(0,g),I.length!==2&&I.length!==4)throw new Error("Wrong input string for conversion");let W=parseInt(I.substring(0,2),10);if(isNaN(W.valueOf()))throw new Error("Wrong input string for conversion");if(o=f*W,I.length===4){if(W=parseInt(I.substring(2,4),10),isNaN(W.valueOf()))throw new Error("Wrong input string for conversion");a=f*W}}}let c=r.indexOf(".");if(c===-1&&(c=r.indexOf(",")),c!==-1){let f=new Number(`0${r.substring(c)}`);if(isNaN(f.valueOf()))throw new Error("Wrong input string for conversion");n=f.valueOf(),i=r.substring(0,c)}else i=r;switch(!0){case i.length===8:if(s=/(\d{4})(\d{2})(\d{2})/gi,c!==-1)throw new Error("Wrong input string for conversion");break;case i.length===10:if(s=/(\d{4})(\d{2})(\d{2})(\d{2})/gi,c!==-1){let f=60*n;this.minute=Math.floor(f),f=60*(f-this.minute),this.second=Math.floor(f),f=1e3*(f-this.second),this.millisecond=Math.floor(f)}break;case i.length===12:if(s=/(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})/gi,c!==-1){let f=60*n;this.second=Math.floor(f),f=1e3*(f-this.second),this.millisecond=Math.floor(f)}break;case i.length===14:if(s=/(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})/gi,c!==-1){let f=1e3*n;this.millisecond=Math.floor(f)}break;default:throw new Error("Wrong input string for conversion")}let l=s.exec(i);if(l===null)throw new Error("Wrong input string for conversion");for(let f=1;f<l.length;f++)switch(f){case 1:this.year=parseInt(l[f],10);break;case 2:this.month=parseInt(l[f],10);break;case 3:this.day=parseInt(l[f],10);break;case 4:this.hour=parseInt(l[f],10)+o;break;case 5:this.minute=parseInt(l[f],10)+a;break;case 6:this.second=parseInt(l[f],10);break;default:throw new Error("Wrong input string for conversion")}if(t===!1){let f=new Date(this.year,this.month,this.day,this.hour,this.minute,this.second,this.millisecond);this.year=f.getUTCFullYear(),this.month=f.getUTCMonth(),this.day=f.getUTCDay(),this.hour=f.getUTCHours(),this.minute=f.getUTCMinutes(),this.second=f.getUTCSeconds(),this.millisecond=f.getUTCMilliseconds()}}toString(e="iso"){if(e==="iso"){let t=[];return t.push(String(this.year).padStart(4,"0")),t.push(String(this.month).padStart(2,"0")),t.push(String(this.day).padStart(2,"0")),t.push(String(this.hour).padStart(2,"0")),t.push(String(this.minute).padStart(2,"0")),t.push(String(this.second).padStart(2,"0")),this.millisecond!==0&&(t.push("."),t.push(String(this.millisecond).padStart(3,"0").replace(/0+$/,""))),t.push("Z"),t.join("")}return super.toString(e)}toJSON(){return{...super.toJSON(),millisecond:this.millisecond}}},sp=class extends Bt{static{E.DATE=this}static{this.NAME="DATE"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=31}},op=class extends Bt{static{E.TimeOfDay=this}static{this.NAME="TimeOfDay"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=32}},ap=class extends Bt{static{E.DateTime=this}static{this.NAME="DateTime"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=33}},cp=class extends Bt{static{E.Duration=this}static{this.NAME="Duration"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=34}},up=class extends Bt{static{E.TIME=this}static{this.NAME="TIME"}constructor(e={}){super(e),this.idBlock.tagClass=1,this.idBlock.tagNumber=14}},St=class{constructor({name:e="",optional:t=!1}={}){this.name=e,this.optional=t}},vs=class extends St{constructor({value:e=[],...t}={}){super(t),this.value=e}},Fi=class extends St{constructor({value:e=new St,local:t=!1,...r}={}){super(r),this.value=e,this.local=t}},lp=class{get data(){return this.dataView.slice().buffer}set data(e){this.dataView=_(e)}constructor({data:e=Wr}={}){this.dataView=_(e)}fromBER(e,t,r){let i=t+r;return this.dataView=_(e).subarray(t,i),i}toBER(e){return this.dataView.slice().buffer}};function fp(e,t){return Ze(e,{...t,encodingRules:"DER",requireFullInput:!0})}function Vu(e){return e.maxDepth!==void 0||e.maxNodes!==void 0||e.maxContentLength!==void 0}function bs(e,t,r){return Mr(e,t,r,{parse:Et(),options:{}})}function Mr(e,t,r,i){if(i.failure)return i.failure;let{node:n,depth:s}=i.parse,o=i.parse.positions?.get(t);o&&(i.parse.node=o,i.parse.depth=o.depth);try{return dp(e,t,r,i)}finally{i.parse.node=n,i.parse.depth=s}}function dp(e,t,r,i){if(r instanceof vs){let s;for(let o of r.value){let a=Mr(e,t,o,i);if(i.failure)return i.failure;if(a.verified)return{verified:!0,result:e};a.diagnostic&&(s=a.diagnostic)}{let o={verified:!1,result:{error:"Wrong values for Choice type"},...s?{diagnostic:s}:{}};return r.hasOwnProperty("name")&&(o.name=r.name),o}}if(r instanceof St)return r.hasOwnProperty("name")&&(e[r.name]=t),{verified:!0,result:e};if(!(e instanceof Object))return{verified:!1,result:{error:"Wrong root object"}};if(!(t instanceof Object))return{verified:!1,result:{error:"Wrong ASN.1 data"}};if(!(r instanceof Object))return{verified:!1,result:{error:"Wrong ASN.1 schema"}};if(!("idBlock"in r))return{verified:!1,result:{error:"Wrong ASN.1 schema"}};if(!("fromBER"in r.idBlock))return{verified:!1,result:{error:"Wrong ASN.1 schema"}};if(!("toBER"in r.idBlock))return{verified:!1,result:{error:"Wrong ASN.1 schema"}};let n=r.idBlock.toBER(!1);if(n.byteLength===0)return{verified:!1,result:{error:"Error encoding idBlock for ASN.1 schema"}};if(r.idBlock.fromBER(n,0,n.byteLength)===-1)return{verified:!1,result:{error:"Error decoding idBlock for ASN.1 schema"}};if(r.idBlock.hasOwnProperty("tagClass")===!1)return{verified:!1,result:{error:"Wrong ASN.1 schema"}};if(r.idBlock.tagClass!==t.idBlock.tagClass)return{verified:!1,result:e};if(r.idBlock.hasOwnProperty("tagNumber")===!1)return{verified:!1,result:{error:"Wrong ASN.1 schema"}};if(r.idBlock.tagNumber!==t.idBlock.tagNumber)return{verified:!1,result:e};if(r.idBlock.hasOwnProperty("isConstructed")===!1)return{verified:!1,result:{error:"Wrong ASN.1 schema"}};if(r.idBlock.isConstructed!==t.idBlock.isConstructed)return{verified:!1,result:e};if(!("isHexOnly"in r.idBlock))return{verified:!1,result:{error:"Wrong ASN.1 schema"}};if(r.idBlock.isHexOnly!==t.idBlock.isHexOnly)return{verified:!1,result:e};if(r.idBlock.isHexOnly){if(!("valueHexView"in r.idBlock))return{verified:!1,result:{error:"Wrong ASN.1 schema"}};let s=r.idBlock.valueHexView,o=t.idBlock.valueHexView;if(s.length!==o.length)return{verified:!1,result:e};for(let a=0;a<s.length;a++)if(s[a]!==o[1])return{verified:!1,result:e}}if(r.name&&(r.name=r.name.replace(/^\s+|\s+$/g,""),r.name&&(e[r.name]=t)),r instanceof E.Constructed){let s=0,o={verified:!1,result:{error:"Unknown error"}},a=r.valueBlock.value.length;if(a>0&&r.valueBlock.value[0]instanceof Fi&&(a=t.valueBlock.value.length),a===0)return{verified:!0,result:e};if(t.valueBlock.value.length===0&&r.valueBlock.value.length!==0){let c=!0;for(let l=0;l<r.valueBlock.value.length;l++)c=c&&(r.valueBlock.value[l].optional||!1);return c?{verified:!0,result:e}:(r.name&&(r.name=r.name.replace(/^\s+|\s+$/g,""),r.name&&delete e[r.name]),e.error="Inconsistent object length",{verified:!1,result:e})}for(let c=0;c<a;c++)if(c-s>=t.valueBlock.value.length){if(r.valueBlock.value[c].optional===!1){let l={verified:!1,result:e};return e.error="Inconsistent length between ASN.1 data and schema",r.name&&(r.name=r.name.replace(/^\s+|\s+$/g,""),r.name&&(delete e[r.name],l.name=r.name)),l}}else if(r.valueBlock.value[0]instanceof Fi){if(o=Mr(e,t.valueBlock.value[c],r.valueBlock.value[0].value,i),i.failure)return i.failure;if(o.verified===!1)if(r.valueBlock.value[0].optional)s++;else return r.name&&(r.name=r.name.replace(/^\s+|\s+$/g,""),r.name&&delete e[r.name]),o;if("name"in r.valueBlock.value[0]&&r.valueBlock.value[0].name.length>0){let l={};"local"in r.valueBlock.value[0]&&r.valueBlock.value[0].local?l=t:l=e,typeof l[r.valueBlock.value[0].name]>"u"&&(l[r.valueBlock.value[0].name]=[]),l[r.valueBlock.value[0].name].push(t.valueBlock.value[c])}}else{if(o=Mr(e,t.valueBlock.value[c-s],r.valueBlock.value[c],i),i.failure)return i.failure;if(o.verified===!1)if(r.valueBlock.value[c].optional)s++;else return r.name&&(r.name=r.name.replace(/^\s+|\s+$/g,""),r.name&&delete e[r.name]),o}if(o.verified===!1){let c={verified:!1,result:e};return r.name&&(r.name=r.name.replace(/^\s+|\s+$/g,""),r.name&&(delete e[r.name],c.name=r.name)),c}return{verified:!0,result:e}}if(r.primitiveSchema&&"valueHexView"in t.valueBlock){let s=t.valueBlock.valueHexView,o=i.parse.encodingRules==="DER"||Vu(i.options),a=o?i.parse:Et(i.options);a.positions=i.parse.positions;let{baseOffset:c,diagnostic:l}=a,f=i.parse.node;if(f){let I=t.idBlock.tagClass===1&&t.idBlock.tagNumber===3?1:0;a.baseOffset=f.contentOffset+I,o||(a.depth=f.depth+1,a.maxDepth+=a.depth)}a.diagnostic=void 0;let g;try{g=po(s,{requireFullInput:i.options.requireFullInput,copyInput:!1},a,o)}finally{a.baseOffset=c,a.diagnostic=l}if(g.offset===-1){let I={verified:!1,result:g.result,...g.diagnostic?{diagnostic:g.diagnostic}:{}};return r.name&&(r.name=r.name.replace(/^\s+|\s+$/g,""),r.name&&(delete e[r.name],I.name=r.name)),o&&a.resourceLimitExceeded&&(i.failure=I),I}return Mr(e,g.result,r.primitiveSchema,i)}return{verified:!0,result:e}}function hp(e,t,r={}){if(!(t instanceof Object))return{verified:!1,result:{error:"Wrong ASN.1 schema type"}};let i=Et(r);(i.encodingRules==="DER"||r.requireFullInput||Vu(r))&&(i.positions=new WeakMap);let n=po(e,{...r,copyInput:r.copyInput??!1},i);return n.offset===-1?{verified:!1,result:n.result,...n.diagnostic?{diagnostic:n.diagnostic}:{}}:Mr(n.result,n.result,t,{parse:i,options:r})}var pp={checkPrimitiveEncoding:wt,checkSetOfOrder:Ah,checkSetOrder:wh,compareSetOfElements:Bu};Jd({BitString:xt,Integer:lt,OctetString:It,Primitive:Kr,Constructed:le,Sequence:be,Set:ke},{BaseBlock:oe,ViewWriter:$r,LocalIdentificationBlock:Xi,LocalLengthBlock:Ji,LocalIntegerValueBlock:ps,LocalOctetStringValueBlock:go,LocalConstructedValueBlock:ut,LocalBitStringValueBlock:yo,LocalPrimitiveValueBlock:ho,originalBaseBlockToBER:dh,originalWriterWrite:jd,originalWriterFinal:Ld,originalIdentificationToBER:$d,originalLengthToBER:Kd,originalIntegerToBER:Gh,originalOctetStringToBER:Wh,originalBitStringToBER:Kh,originalConstructedToBER:Mh,originalPrimitiveToBER:_h});Eh({Integer:lt,Null:Ct,Sequence:be});var v=(function(e){return e[e.Sequence=0]="Sequence",e[e.Set=1]="Set",e[e.Choice=2]="Choice",e})({}),d=(function(e){return e[e.Any=1]="Any",e[e.Boolean=2]="Boolean",e[e.OctetString=3]="OctetString",e[e.BitString=4]="BitString",e[e.Integer=5]="Integer",e[e.Enumerated=6]="Enumerated",e[e.ObjectIdentifier=7]="ObjectIdentifier",e[e.Utf8String=8]="Utf8String",e[e.BmpString=9]="BmpString",e[e.UniversalString=10]="UniversalString",e[e.NumericString=11]="NumericString",e[e.PrintableString=12]="PrintableString",e[e.TeletexString=13]="TeletexString",e[e.VideotexString=14]="VideotexString",e[e.IA5String=15]="IA5String",e[e.GraphicString=16]="GraphicString",e[e.VisibleString=17]="VisibleString",e[e.GeneralString=18]="GeneralString",e[e.CharacterString=19]="CharacterString",e[e.UTCTime=20]="UTCTime",e[e.GeneralizedTime=21]="GeneralizedTime",e[e.DATE=22]="DATE",e[e.TimeOfDay=23]="TimeOfDay",e[e.DateTime=24]="DateTime",e[e.Duration=25]="Duration",e[e.TIME=26]="TIME",e[e.Null=27]="Null",e[e.RelativeObjectIdentifier=28]="RelativeObjectIdentifier",e})({});var K=class{buffer;get byteLength(){return this.buffer.byteLength}get byteOffset(){return 0}constructor(e){typeof e=="number"?this.buffer=new ArrayBuffer(e):P(e)?this.buffer=R(e):Array.isArray(e)?this.buffer=new Uint8Array(e).buffer:this.buffer=new ArrayBuffer(0)}fromASN(e){if(!(e instanceof It))throw new TypeError("Argument 'asn' is not instance of ASN.1 OctetString");return this.buffer=R(e.valueBlock.valueHex),this}toASN(){return new It({valueHex:this.buffer})}toSchema(e){return new It({name:e})}};var Mu={fromASN:e=>e instanceof Ct?null:R(e.valueBeforeDecodeView),toASN:e=>{if(e===null)return new Ct;let t=Ze(e,{maxDepth:1/0,maxNodes:1/0,maxContentLength:1/0});if(t.result.error)throw new Error(t.result.error);return t.result}},Hu={fromASN:e=>e.valueBlock.valueHexView.byteLength>=4?e.valueBlock.toString():e.valueBlock.valueDec,toASN:e=>{if(typeof e=="string"&&/^\s*[+-]?\d+\s*$/.test(e)){let t=BigInt(e),r=+e;return Number.isInteger(r)&&BigInt(r)===t?new lt({value:r}):lt.fromBigInt(t)}return new lt({value:+e})}},Uu={fromASN:e=>{let{valueHexView:t,valueDec:r}=e.valueBlock;if(t.byteLength<4)return r;let i=t[0]>=128,n=i?255:0,s=0;for(;t[s]===n;)s++;if(t.byteLength-s<=7){let o=i?-1:0;for(;s<t.byteLength;s++)o=o*256+t[s];if(Number.isSafeInteger(o))return o}throw new RangeError("ENUMERATED value is outside the safe integer range")},toASN:e=>new vo({value:e})},te={fromASN:e=>R(e.valueBlock.valueHexView),toASN:e=>new lt({valueHex:e})};var $u={fromASN:e=>R(e.valueBlock.valueHexView),toASN:e=>new xt({valueHex:e})},Wu={fromASN:e=>e.valueBlock.toString(),toASN:e=>new Ao({value:e})},Ku={fromASN:e=>e.valueBlock.toString(),toASN:e=>new So({value:e})},Gu={fromASN:e=>e.valueBlock.value,toASN:e=>new mo({value:e})},nr={fromASN:e=>R(e.valueBlock.valueHexView),toASN:e=>new It({valueHex:e})};function Oe(e){return{fromASN:t=>t.valueBlock.value,toASN:t=>new e({value:t})}}var As=Oe(Bt),qu=Oe(wo),Fu=Oe(_o),zu=Oe(Eo),Xu=Oe(Co),Ju=Oe(Io),Zu=Oe(xo),Yu=Oe(Bo),Qu=Oe(ko),el=Oe(gs),tl=Oe(No),rl=Oe(Oo),il={fromASN:e=>e.toDate(),toASN:e=>new ys({valueDate:e})},nl={fromASN:e=>e.toDate(),toASN:e=>new Ro({valueDate:e})},sl={fromASN:()=>null,toASN:()=>new Ct};function sr(e){switch(e){case 1:return Mu;case 4:return $u;case 9:return qu;case 2:return Gu;case 19:return rl;case 6:return Uu;case 18:return tl;case 21:return nl;case 16:return Qu;case 15:return Yu;case 5:return Hu;case 27:return sl;case 11:return zu;case 7:return Wu;case 28:return Ku;case 3:return nr;case 12:return Xu;case 13:return Ju;case 20:return il;case 10:return Fu;case 8:return As;case 14:return Zu;case 17:return el;default:return null}}var Zi=class{unusedBits=0;value=new ArrayBuffer(0);constructor(e,t=0){if(e)if(typeof e=="number")this.fromNumber(e);else if(P(e))this.unusedBits=t,this.value=R(e);else throw TypeError("Unsupported type of 'params' argument for BitString")}fromASN(e){if(!(e instanceof xt))throw new TypeError("Argument 'asn' is not instance of ASN.1 BitString");return this.unusedBits=e.valueBlock.unusedBits,this.value=R(e.valueBlock.valueHex),this}toASN(){return new xt({unusedBits:this.unusedBits,valueHex:this.value})}toSchema(e){return new xt({name:e})}toNumber(){let e="",t=new Uint8Array(this.value);for(let r of t)e+=r.toString(2).padStart(8,"0");return e=e.split("").reverse().join(""),this.unusedBits&&(e=e.slice(this.unusedBits).padStart(this.unusedBits,"0")),parseInt(e,2)}fromNumber(e){let t=e.toString(2),r=t.length+7>>3;this.unusedBits=(r<<3)-t.length;let i=new Uint8Array(r);t=t.padStart(r<<3,"0").split("").reverse().join("");let n=0;for(;n<r;)i[n]=parseInt(t.slice(n<<3,(n<<3)+8),2),n++;this.value=i.buffer}};function Ce(e){return typeof e=="function"&&e.prototype?e.prototype.toASN&&e.prototype.fromASN?!0:Ce(e.prototype):!!(e&&typeof e=="object"&&"toASN"in e&&"fromASN"in e)}function Po(e){if(e){let t=Object.getPrototypeOf(e);return t?.prototype?.constructor===Array?!0:Po(t)}return!1}function ol(e,t){if(!(e&&t)||e.byteLength!==t.byteLength)return!1;let r=new Uint8Array(e),i=new Uint8Array(t);for(let n=0;n<e.byteLength;n++)if(r[n]!==i[n])return!1;return!0}var al=class{items=new WeakMap;has(e){return this.items.has(e)}get(e,t=!1){let r=this.items.get(e);if(!r)throw new Error(`Cannot get schema for '${e.prototype.constructor.name}' target`);if(t&&!r.schema)throw new Error(`Schema '${e.prototype.constructor.name}' doesn't contain ASN.1 schema. Call 'AsnSchemaStorage.cache'.`);return r}cache(e){let t=this.get(e);t.schema||(t.schema=this.create(e,!0))}createDefault(e){let t={type:0,items:{}},r=this.findParentSchema(e);return r&&(Object.assign(t,r),t.items=Object.assign({},t.items,r.items)),t}create(e,t){let r=this.items.get(e)||this.createDefault(e),i=[];for(let n in r.items){let s=r.items[n],o=t?n:"",a=s.context!==null&&s.context!==void 0,c=a&&!!s.implicit,l;if(typeof s.type=="number"){let g=d[s.type],I=Ye[g];if(!I)throw new Error(`Cannot get ASN1 class by name '${g}'`);l=new I({name:o})}else if(Ce(s.type))l=new s.type().toSchema(o);else if(s.optional||c){let g=this.get(s.type);!(c&&!s.repeated)&&(!s.optional||g.type===2)?l=new St({name:o}):(l=this.create(s.type,!1),l.name=o)}else l=new St({name:o});let f=!!s.optional||s.defaultValue!==void 0;if(s.repeated&&(l.name="",l=new(s.repeated==="set"?ke:be)({name:o,value:[new Fi({value:l})]})),a)if(c)if(typeof s.type=="number"||Ce(s.type)){let g=s.repeated?le:Kr;i.push(new g({name:o,optional:f,idBlock:{tagClass:3,tagNumber:s.context}}))}else{let g="valueBlock"in l?l.valueBlock.value:l.value;i.push(new le({name:o,optional:f,idBlock:{tagClass:3,tagNumber:s.context},value:g}))}else i.push(new le({optional:f,idBlock:{tagClass:3,tagNumber:s.context},value:[l]}));else l.optional=f,i.push(l)}switch(r.type){case 0:return new be({value:i,name:""});case 1:return new ke({value:i,name:""});case 2:return new vs({value:i,name:""});default:throw new Error("Unsupported ASN1 type in use")}}set(e,t){return this.items.set(e,t),this}findParentSchema(e){let t=Object.getPrototypeOf(e);return t?this.items.get(t)||this.findParentSchema(t):null}};var ae=new al;var b=e=>t=>{let r;ae.has(t)?r=ae.get(t):(r=ae.createDefault(t),ae.set(t,r)),Object.assign(r,e)};var u=e=>(t,r)=>{let i;ae.has(t.constructor)?i=ae.get(t.constructor):(i=ae.createDefault(t.constructor),ae.set(t.constructor,i));let n=Object.assign({},e);if(typeof n.type=="number"&&!n.converter){let s=sr(e.type);if(!s)throw new Error(`Cannot get default converter for property '${r}' of ${t.constructor.name}`);n.converter=s}n.raw=e.raw,i.items[r]=n};var kt=class extends Error{schemas=[]};var cl=class{static parse(e,t,r){let i=Ze(R(e),r?.berOptions);if(i.result.error)throw new Error(i.result.error);return this.fromASN(i.result,t,r)}static fromASN(e,t,r){try{if(Ce(t))return new t().fromASN(e);let i=ae.get(t);ae.cache(t);let n=i.schema,s=this.handleChoiceTypes(e,i,t,n,r);if(s?.result)return s.result;s?.targetSchema&&(n=s.targetSchema);let o=this.handleSequenceTypes(e,i,t,n),a=new t;return this.clearChoiceProperties(a,i,c=>!!o.result[c]),Po(t)?this.handleArrayTypes(e,i,t,r):(this.processSchemaItems(i,o,a,r),a)}catch(i){throw i instanceof kt&&i.schemas.push(t.name),i}}static handleChoiceTypes(e,t,r,i,n){if(e.constructor===le&&t.type===2&&e.idBlock.tagClass===3)for(let s in t.items){let o=t.items[s];if(o.context===e.idBlock.tagNumber&&o.implicit&&!o.repeated&&typeof o.type=="function"&&ae.has(o.type)){let a=ae.get(o.type);if(a&&a.type===0){let c=new be;if("value"in e.valueBlock&&Array.isArray(e.valueBlock.value)&&"value"in c.valueBlock){c.valueBlock.value=e.valueBlock.value;let l=this.fromASN(c,o.type,n),f=new r;return this.clearChoiceProperties(f,t,g=>g===s),f[s]=l,{result:f}}}}}else if(e.constructor===le&&t.type!==2){let s=new le({idBlock:{tagClass:3,tagNumber:e.idBlock.tagNumber},value:t.schema.valueBlock.value});for(let o in t.items)delete e[o];return{targetSchema:s}}return null}static clearChoiceProperties(e,t,r){if(t.type===2)for(let i in t.items)!r(i)&&e[i]!==void 0&&(e[i]=void 0)}static handleSequenceTypes(e,t,r,i){if(t.type===0){let n=bs({},e,i);if(!n.verified)throw new kt(`Data does not match to ${r.name} ASN1 schema.${n.result.error?` ${n.result.error}`:""}`);return n}else{let n=bs({},e,i);if(!n.verified)throw new kt(`Data does not match to ${r.name} ASN1 schema.${n.result.error?` ${n.result.error}`:""}`);return n}}static isOptionalChoiceField(e){return e.optional&&typeof e.type=="function"&&ae.has(e.type)&&ae.get(e.type).type===2}static getAsn1Type(e){let t=d[e],r=Ye[t];if(!r)throw new Error(`Cannot get '${t}' class from asn1js module`);return r}static assertItemTypes(e,t){if(t===1||e.length===0)return;let r=typeof t=="number",i=r?new(this.getAsn1Type(t)):new t().toSchema(""),n=r?d[t]:t.name;if(!("idBlock"in i))return;let{tagClass:s,tagNumber:o}=i.idBlock;for(let[a,c]of e.entries())if(c.idBlock.tagClass!==s||c.idBlock.tagNumber!==o)throw new kt(`Item ${a} of the ASN.1 parsed value is not of type ${n}.`)}static handleArrayTypes(e,t,r,i){let n=this.getConstructedItems(e),s=t.itemType;if((typeof s=="number"||Ce(s))&&this.assertItemTypes(n,s),typeof s=="number"){let o=sr(s);if(!o)throw new Error(`Cannot get default converter for array item of ${r.name} ASN1 schema`);return r.from(n,a=>o.fromASN(a))}else return r.from(n,o=>this.fromASN(o,s,i))}static processSchemaItems(e,t,r,i){for(let n in e.items){let s=t.result[n];if(!s)continue;let o=e.items[n],a=o.type,c;typeof a=="number"||Ce(a)?c=this.processPrimitiveSchemaItem(s,o,a,i):c=this.processComplexSchemaItem(s,o,a,i),c&&typeof c=="object"&&"value"in c&&"raw"in c?(r[n]=c.value,r[`${n}Raw`]=c.raw):r[n]=c}}static processPrimitiveSchemaItem(e,t,r,i){let n=t.converter??(Ce(r)?new r:null);if(!n)throw new Error("Converter is empty");return t.repeated?this.processRepeatedPrimitiveItem(e,t,n,i):this.processSinglePrimitiveItem(e,t,r,n,i)}static processRepeatedPrimitiveItem(e,t,r,i){if(t.implicit){let n=new(t.repeated==="sequence"?be:ke);n.valueBlock=e.valueBlock;let s=Ze(n.toBER(!1),i?.berOptions);if(s.offset===-1)throw new Error(`Cannot parse the child item. ${s.result.error}`);let o=this.getConstructedItems(s.result);return this.assertItemTypes(o,t.type),Array.from(o,a=>r.fromASN(a))}else return Array.from(this.getConstructedItems(e),n=>r.fromASN(n))}static getConstructedItems(e){if(!("value"in e.valueBlock&&Array.isArray(e.valueBlock.value)))throw new Error("Cannot get items from the ASN.1 parsed value. ASN.1 object is not constructed.");return e.valueBlock.value}static processSinglePrimitiveItem(e,t,r,i,n){let s=e;if(t.implicit){let o;if(Ce(r)?o=new r().toSchema(""):o=new(this.getAsn1Type(r)),r===27&&"valueHexView"in s.valueBlock&&s.valueBlock.valueHexView.byteLength>0)throw new kt("Cannot parse the IMPLICIT Null value. NULL contents must be empty");o.valueBlock=s.valueBlock;let a=Ze(o.toBER(!1),n?.berOptions);if(a.offset===-1){let c=typeof r=="number"?d[r]:r.name;throw new kt(`Cannot parse the IMPLICIT ${c} value. ${a.result.error}`)}s=a.result}return i.fromASN(s)}static processComplexSchemaItem(e,t,r,i){if(t.repeated)return Array.from(this.getConstructedItems(e),n=>this.fromASN(n,r,i));{let n=this.handleImplicitTagging(e,t,r);if(this.isOptionalChoiceField(t))try{return this.fromASN(n,r,i)}catch(s){if(s instanceof kt&&/Wrong values for Choice type/.test(s.message))return;throw s}else{let s=this.fromASN(n,r,i);return t.raw?{value:s,raw:e.valueBeforeDecodeView}:s}}}static handleImplicitTagging(e,t,r){if(t.implicit&&typeof t.context=="number"){let i=ae.get(r);if(i.type===0){let n=new be;if("value"in e.valueBlock&&Array.isArray(e.valueBlock.value)&&"value"in n.valueBlock)return n.valueBlock.value=e.valueBlock.value,n}else if(i.type===1){let n=new ke;if("value"in e.valueBlock&&Array.isArray(e.valueBlock.value)&&"value"in n.valueBlock)return n.valueBlock.value=e.valueBlock.value,n}}return e}};var ul=class ll{static serialize(t){return t instanceof oe?t.toBER(!1):this.toASN(t).toBER(!1)}static toASN(t){if(t&&typeof t=="object"&&Ce(t))return t.toASN();if(!(t&&typeof t=="object"))throw new TypeError("Parameter 1 should be type of Object.");let r=t.constructor,i=ae.get(r);ae.cache(r);let n=[];if(!i.itemType&&i.type===2){let o=Object.keys(i.items).filter(a=>!this.isDefaultOrUnset(i.items[a],t[a]));if(o.length>1)throw new Error(`Schema '${r.name}' has wrong data. Choice must have only one selected alternative, but got: ${o.join(", ")}.`)}if(i.itemType){if(!Array.isArray(t))throw new TypeError("Parameter 1 should be type of Array.");if(typeof i.itemType=="number"){let o=sr(i.itemType);if(!o)throw new Error(`Cannot get default converter for array item of ${r.name} ASN1 schema`);n=t.map(a=>o.toASN(a))}else n=t.map(o=>this.toAsnItem({type:i.itemType},"[]",r,o))}else for(let o in i.items){let a=i.items[o],c=t[o];if(this.isDefaultOrUnset(a,c))continue;let l=ll.toAsnItem(a,o,r,c);if(typeof a.context=="number")if(a.implicit)if(!a.repeated&&(typeof a.type=="number"||Ce(a.type))){let f={};f.valueHex=l instanceof Ct?R(l.valueBeforeDecodeView):l.valueBlock.toBER(),n.push(new Kr({optional:a.optional,idBlock:{tagClass:3,tagNumber:a.context},...f}))}else n.push(new le({optional:a.optional,idBlock:{tagClass:3,tagNumber:a.context},value:l.valueBlock.value}));else n.push(new le({optional:a.optional,idBlock:{tagClass:3,tagNumber:a.context},value:[l]}));else a.repeated?n=n.concat(l):n.push(l)}let s;switch(i.type){case 0:s=new be({value:n});break;case 1:s=new ke({value:n});break;case 2:if(!n[0])throw new Error(`Schema '${r.name}' has wrong data. Choice cannot be empty.`);s=n[0]}return s}static isDefaultOrUnset(t,r){return r===void 0||t.defaultValue===r||typeof t.defaultValue=="object"&&typeof r=="object"&&ol(this.serialize(t.defaultValue),this.serialize(r))}static toAsnItem(t,r,i,n){let s;if(typeof t.type=="number"){let o=t.converter;if(!o)throw new Error(`Property '${r}' doesn't have converter for type ${d[t.type]} in schema '${i.name}'`);if(t.repeated){if(!Array.isArray(n))throw new TypeError("Parameter 'objProp' should be type of Array.");let a=Array.from(n,c=>o.toASN(c));s=new(t.repeated==="sequence"?be:ke)({value:a})}else s=o.toASN(n)}else if(t.repeated){if(!Array.isArray(n))throw new TypeError("Parameter 'objProp' should be type of Array.");let o=Array.from(n,a=>this.toASN(a));s=new(t.repeated==="sequence"?be:ke)({value:o})}else s=this.toASN(n);return s}};var $=class extends Array{constructor(e=[]){if(typeof e=="number")super(e);else{super();for(let t of e)this.push(t)}}};var A=class fl{static serialize(t){return ul.serialize(t)}static parse(t,r,i){return cl.parse(t,r,i)}static toString(t,r){let i=P(t)?R(t):fl.serialize(t),n=Ze(i,r?.berOptions);if(n.offset===-1)throw new Error(`Cannot decode ASN.1 data. ${n.result.error}`);return n.result.toString()}};function p(e,t,r,i){var n=arguments.length,s=n<3?t:i===null?i=Object.getOwnPropertyDescriptor(t,r):i,o;if(typeof Reflect=="object"&&typeof Reflect.decorate=="function")s=Reflect.decorate(e,t,r,i);else for(var a=e.length-1;a>=0;a--)(o=e[a])&&(s=(n<3?o(s):n>3?o(t,r,s):o(t,r))||s);return n>3&&s&&Object.defineProperty(t,r,s),s}var w=class dl{algorithm="";parameters;constructor(t={}){Object.assign(this,t)}isEqual(t){return t instanceof dl&&t.algorithm==this.algorithm&&(t.parameters&&this.parameters&&at(t.parameters,this.parameters)||t.parameters===this.parameters)}};p([u({type:d.ObjectIdentifier})],w.prototype,"algorithm",void 0);p([u({type:d.Any,optional:!0})],w.prototype,"parameters",void 0);var Qe=class{type="";values=[];constructor(e={}){Object.assign(this,e)}};p([u({type:d.ObjectIdentifier})],Qe.prototype,"type",void 0);p([u({type:d.Any,repeated:"set"})],Qe.prototype,"values",void 0);var To,Do,jo,re=class{teletexString;printableString;universalString;utf8String;bmpString;constructor(t={}){Object.assign(this,t)}toString(){return this.bmpString||this.printableString||this.teletexString||this.universalString||this.utf8String||""}};p([u({type:d.TeletexString})],re.prototype,"teletexString",void 0);p([u({type:d.PrintableString})],re.prototype,"printableString",void 0);p([u({type:d.UniversalString})],re.prototype,"universalString",void 0);p([u({type:d.Utf8String})],re.prototype,"utf8String",void 0);p([u({type:d.BmpString})],re.prototype,"bmpString",void 0);re=p([b({type:v.Choice})],re);var or=class extends re{ia5String;anyValue;constructor(t={}){super(t),Object.assign(this,t)}toString(){return this.ia5String||(this.anyValue?O.encode(this.anyValue):super.toString())}};p([u({type:d.IA5String})],or.prototype,"ia5String",void 0);p([u({type:d.Any})],or.prototype,"anyValue",void 0);or=p([b({type:v.Choice})],or);var Gr=class{type="";value=new or;constructor(e={}){Object.assign(this,e)}};p([u({type:d.ObjectIdentifier})],Gr.prototype,"type",void 0);p([u({type:or})],Gr.prototype,"value",void 0);var ft=To=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,To.prototype)}};ft=To=p([b({type:v.Set,itemType:Gr})],ft);var Ss=Do=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,Do.prototype)}};Ss=Do=p([b({type:v.Sequence,itemType:ft})],Ss);var G=jo=class extends Ss{constructor(t){super(t),Object.setPrototypeOf(this,jo.prototype)}};G=jo=p([b({type:v.Sequence})],G);var ge=class{algorithm=new w;subjectPublicKey=new ArrayBuffer(0);constructor(e={}){Object.assign(this,e)}};p([u({type:w})],ge.prototype,"algorithm",void 0);p([u({type:d.BitString})],ge.prototype,"subjectPublicKey",void 0);var ie=class{utcTime;generalTime;constructor(t){if(t)if(typeof t=="string"||typeof t=="number"||t instanceof Date){let r=new Date(t);r.setUTCMilliseconds(0),r.getUTCFullYear()>2049?this.generalTime=r:this.utcTime=r}else Object.assign(this,t)}getTime(){let t=this.utcTime||this.generalTime;if(!t)throw new Error("Cannot get time from CHOICE object");return t}};p([u({type:d.UTCTime})],ie.prototype,"utcTime",void 0);p([u({type:d.GeneralizedTime})],ie.prototype,"generalTime",void 0);ie=p([b({type:v.Choice})],ie);var qr=class{notBefore=new ie(new Date);notAfter=new ie(new Date);constructor(e){e&&(this.notBefore=new ie(e.notBefore),this.notAfter=new ie(e.notAfter))}};p([u({type:ie})],qr.prototype,"notBefore",void 0);p([u({type:ie})],qr.prototype,"notAfter",void 0);var Lo,Ae=class hl{static CRITICAL=!1;extnID="";critical=hl.CRITICAL;extnValue=new K;constructor(t={}){Object.assign(this,t)}};p([u({type:d.ObjectIdentifier})],Ae.prototype,"extnID",void 0);p([u({type:d.Boolean,defaultValue:Ae.CRITICAL})],Ae.prototype,"critical",void 0);p([u({type:K})],Ae.prototype,"extnValue",void 0);var Ie=Lo=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,Lo.prototype)}};Ie=Lo=p([b({type:v.Sequence,itemType:Ae})],Ie);var Yi=(function(e){return e[e.v1=0]="v1",e[e.v2=1]="v2",e[e.v3=2]="v3",e})({});var Se=class{version=0;serialNumber=new ArrayBuffer(0);signature=new w;issuer=new G;validity=new qr;subject=new G;subjectPublicKeyInfo=new ge;issuerUniqueID;subjectUniqueID;extensions;constructor(e={}){Object.assign(this,e)}};p([u({type:d.Integer,context:0,defaultValue:0})],Se.prototype,"version",void 0);p([u({type:d.Integer,converter:te})],Se.prototype,"serialNumber",void 0);p([u({type:w})],Se.prototype,"signature",void 0);p([u({type:G})],Se.prototype,"issuer",void 0);p([u({type:qr})],Se.prototype,"validity",void 0);p([u({type:G})],Se.prototype,"subject",void 0);p([u({type:ge})],Se.prototype,"subjectPublicKeyInfo",void 0);p([u({type:d.BitString,context:1,implicit:!0,optional:!0})],Se.prototype,"issuerUniqueID",void 0);p([u({type:d.BitString,context:2,implicit:!0,optional:!0})],Se.prototype,"subjectUniqueID",void 0);p([u({type:Ie,context:3,optional:!0})],Se.prototype,"extensions",void 0);var Re=class{tbsCertificate=new Se;tbsCertificateRaw;signatureAlgorithm=new w;signatureValue=new ArrayBuffer(0);constructor(e={}){Object.assign(this,e)}};p([u({type:Se,raw:!0})],Re.prototype,"tbsCertificate",void 0);p([u({type:w})],Re.prototype,"signatureAlgorithm",void 0);p([u({type:d.BitString})],Re.prototype,"signatureValue",void 0);var Vo=class{static isIPv4(e){return/^(\d{1,3}\.){3}\d{1,3}$/.test(e)}static parseIPv4(e){let t=e.split(".");if(t.length!==4)throw new Error("Invalid IPv4 address");return t.map(r=>{let i=parseInt(r,10);if(isNaN(i)||i<0||i>255)throw new Error("Invalid IPv4 address part");return i})}static parseIPv6(e){let t=e.slice(e.lastIndexOf(":")+1);if(this.isIPv4(t)){let[i,n,s,o]=this.parseIPv4(t);e=`${e.slice(0,-t.length)}${(i<<8|n).toString(16)}:${(s<<8|o).toString(16)}`}let r=this.expandIPv6(e).split(":");if(r.length!==8)throw new Error("Invalid IPv6 address");return r.reduce((i,n)=>{if(!/^[0-9a-f]{1,4}$/i.test(n))throw new Error("Invalid IPv6 address part");let s=parseInt(n,16);return i.push(s>>8&255),i.push(s&255),i},[])}static expandIPv6(e){if(!e.includes("::"))return e;let t=e.split("::");if(t.length>2)throw new Error("Invalid IPv6 address");let r=t[0]?t[0].split(":"):[],i=t[1]?t[1].split(":"):[],n=8-(r.length+i.length);if(n<1)throw new Error("Invalid IPv6 address");return[...r,...Array(n).fill("0"),...i].join(":")}static formatIPv6(e){let t=[];for(let r=0;r<16;r+=2)t.push((e[r]<<8|e[r+1]).toString(16));return this.compressIPv6(t.join(":"))}static compressIPv6(e){let t=e.split(":"),r=-1,i=0,n=-1,s=0;for(let o=0;o<t.length;o++)t[o]==="0"?(n===-1&&(n=o),s++):(s>i&&(r=n,i=s),n=-1,s=0);return s>i&&(r=n,i=s),i>1?`${t.slice(0,r).join(":")}::${t.slice(r+i).join(":")}`:e}static parseCIDR(e){let[t,r,...i]=e.split("/");if(i.length||!/^\d+$/.test(r))throw new Error("Invalid prefix length");let n=parseInt(r,10);if(this.isIPv4(t)){if(n<0||n>32)throw new Error("Invalid IPv4 prefix length");return[this.parseIPv4(t),n]}else{if(n<0||n>128)throw new Error("Invalid IPv6 prefix length");return[this.parseIPv6(t),n]}}static decodeIP(e){if(e.length===64&&parseInt(e,16)===0)return"::/0";if(e.length!==16)return e;let t=parseInt(e.slice(8),16).toString(2).split("").reduce((i,n)=>i+ +n,0),r=e.slice(0,8).replace(/(.{2})/g,i=>`${parseInt(i,16)}.`);return r=r.slice(0,-1),`${r}/${t}`}static toString(e){let t=new Uint8Array(e);if(t.length===4)return Array.from(t).join(".");if(t.length===16)return this.formatIPv6(t);if(t.length===8||t.length===32){let r=t.length/2,i=t.slice(0,r),n=t.slice(r);if(t.every(o=>o===0))return t.length===8?"0.0.0.0/0":"::/0";let s=n.reduce((o,a)=>o+(a.toString(2).match(/1/g)||[]).length,0);return t.length===8?`${Array.from(i).join(".")}/${s}`:`${this.formatIPv6(i)}/${s}`}return this.decodeIP(O.encode(e))}static fromString(e){if(e.includes("/")){let[r,i]=this.parseCIDR(e),n=new Uint8Array(r.length),s=i;for(let a=0;a<n.length;a++)s>=8?(n[a]=255,s-=8):s>0&&(n[a]=255<<8-s,s=0);let o=new Uint8Array(r.length*2);return o.set(r,0),o.set(n,r.length),o.buffer}let t=this.isIPv4(e)?this.parseIPv4(e):this.parseIPv6(e);return new Uint8Array(t).buffer}};var pl={fromASN:e=>Vo.toString(nr.fromASN(e)),toASN:e=>nr.toASN(Vo.fromString(e))},ar=class{typeId="";value=new ArrayBuffer(0);constructor(e={}){Object.assign(this,e)}};p([u({type:d.ObjectIdentifier})],ar.prototype,"typeId",void 0);p([u({type:d.Any,context:0})],ar.prototype,"value",void 0);var ws=class{nameAssigner;partyName=new re;constructor(e={}){Object.assign(this,e)}};p([u({type:re,optional:!0,context:0})],ws.prototype,"nameAssigner",void 0);p([u({type:re,context:1})],ws.prototype,"partyName",void 0);var T=class{otherName;rfc822Name;dNSName;x400Address;directoryName;ediPartyName;uniformResourceIdentifier;iPAddress;registeredID;constructor(t={}){Object.assign(this,t)}};p([u({type:ar,context:0,implicit:!0})],T.prototype,"otherName",void 0);p([u({type:d.IA5String,context:1,implicit:!0})],T.prototype,"rfc822Name",void 0);p([u({type:d.IA5String,context:2,implicit:!0})],T.prototype,"dNSName",void 0);p([u({type:d.Any,context:3,implicit:!0})],T.prototype,"x400Address",void 0);p([u({type:G,context:4,implicit:!1})],T.prototype,"directoryName",void 0);p([u({type:ws,context:5,implicit:!0})],T.prototype,"ediPartyName",void 0);p([u({type:d.IA5String,context:6,implicit:!0})],T.prototype,"uniformResourceIdentifier",void 0);p([u({type:d.OctetString,context:7,implicit:!0,converter:pl})],T.prototype,"iPAddress",void 0);p([u({type:d.ObjectIdentifier,context:8,implicit:!0})],T.prototype,"registeredID",void 0);T=p([b({type:v.Choice})],T);var et="1.3.6.1.5.5.7",cr=`${et}.1`,Mo=`${et}.2`,Nt=`${et}.3`,Qi=`${et}.48`,ml=`${et}.8`,mp=`${Mo}.1`,gp=`${Mo}.2`,_s=`${Qi}.1`,Es=`${Qi}.2`,Cs=`${Qi}.3`,Is=`${Qi}.5`,ne="2.5.29";var yp=`${ml}.9`;var Ho,en=`${cr}.1`,Fr=class{accessMethod="";accessLocation=new T;constructor(e={}){Object.assign(this,e)}};p([u({type:d.ObjectIdentifier})],Fr.prototype,"accessMethod",void 0);p([u({type:T})],Fr.prototype,"accessLocation",void 0);var Ot=Ho=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,Ho.prototype)}};Ot=Ho=p([b({type:v.Sequence,itemType:Fr})],Ot);var ur=`${ne}.35`,zr=class extends K{},dt=class{keyIdentifier;authorityCertIssuer;authorityCertSerialNumber;constructor(e={}){e&&Object.assign(this,e)}};p([u({type:zr,context:0,optional:!0,implicit:!0})],dt.prototype,"keyIdentifier",void 0);p([u({type:T,context:1,optional:!0,implicit:!0,repeated:"sequence"})],dt.prototype,"authorityCertIssuer",void 0);p([u({type:d.Integer,context:2,optional:!0,implicit:!0,converter:te})],dt.prototype,"authorityCertSerialNumber",void 0);var tn=`${ne}.19`,Xr=class{cA=!1;pathLenConstraint;constructor(e={}){Object.assign(this,e)}};p([u({type:d.Boolean,defaultValue:!1})],Xr.prototype,"cA",void 0);p([u({type:d.Integer,optional:!0})],Xr.prototype,"pathLenConstraint",void 0);var rn=class{userCertificate=new ArrayBuffer(0);revocationDate=new ie;crlEntryExtensions;constructor(e={}){Object.assign(this,e)}};p([u({type:d.Integer,converter:te})],rn.prototype,"userCertificate",void 0);p([u({type:ie})],rn.prototype,"revocationDate",void 0);p([u({type:Ae,optional:!0,repeated:"sequence"})],rn.prototype,"crlEntryExtensions",void 0);var Ue=class{version;signature=new w;issuer=new G;thisUpdate=new ie;nextUpdate;revokedCertificates;crlExtensions;constructor(e={}){Object.assign(this,e)}};p([u({type:d.Integer,optional:!0})],Ue.prototype,"version",void 0);p([u({type:w})],Ue.prototype,"signature",void 0);p([u({type:G})],Ue.prototype,"issuer",void 0);p([u({type:ie})],Ue.prototype,"thisUpdate",void 0);p([u({type:ie,optional:!0})],Ue.prototype,"nextUpdate",void 0);p([u({type:rn,repeated:"sequence",optional:!0})],Ue.prototype,"revokedCertificates",void 0);p([u({type:Ae,optional:!0,context:0,repeated:"sequence"})],Ue.prototype,"crlExtensions",void 0);var Rt=class{tbsCertList=new Ue;tbsCertListRaw;signatureAlgorithm=new w;signature=new ArrayBuffer(0);constructor(e={}){Object.assign(this,e)}};p([u({type:Ue,raw:!0})],Rt.prototype,"tbsCertList",void 0);p([u({type:w})],Rt.prototype,"signatureAlgorithm",void 0);p([u({type:d.BitString})],Rt.prototype,"signature",void 0);var Uo,ce=Uo=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,Uo.prototype)}};ce=Uo=p([b({type:v.Sequence,itemType:T})],ce);var $o,sn=`${ne}.32`,vp=`${sn}.0`,tt=class{ia5String;visibleString;bmpString;utf8String;constructor(t={}){Object.assign(this,t)}toString(){return this.ia5String||this.visibleString||this.bmpString||this.utf8String||""}};p([u({type:d.IA5String})],tt.prototype,"ia5String",void 0);p([u({type:d.VisibleString})],tt.prototype,"visibleString",void 0);p([u({type:d.BmpString})],tt.prototype,"bmpString",void 0);p([u({type:d.Utf8String})],tt.prototype,"utf8String",void 0);tt=p([b({type:v.Choice})],tt);var xs=class{organization=new tt;noticeNumbers=[];constructor(e={}){Object.assign(this,e)}};p([u({type:tt})],xs.prototype,"organization",void 0);p([u({type:d.Integer,repeated:"sequence"})],xs.prototype,"noticeNumbers",void 0);var Bs=class{noticeRef;explicitText;constructor(e={}){Object.assign(this,e)}};p([u({type:xs,optional:!0})],Bs.prototype,"noticeRef",void 0);p([u({type:tt,optional:!0})],Bs.prototype,"explicitText",void 0);var nn=class{cPSuri;userNotice;constructor(t={}){Object.assign(this,t)}};p([u({type:d.IA5String})],nn.prototype,"cPSuri",void 0);p([u({type:Bs})],nn.prototype,"userNotice",void 0);nn=p([b({type:v.Choice})],nn);var ks=class{policyQualifierId="";qualifier=new ArrayBuffer(0);constructor(e={}){Object.assign(this,e)}};p([u({type:d.ObjectIdentifier})],ks.prototype,"policyQualifierId",void 0);p([u({type:d.Any})],ks.prototype,"qualifier",void 0);var Zr=class{policyIdentifier="";policyQualifiers;constructor(e={}){Object.assign(this,e)}};p([u({type:d.ObjectIdentifier})],Zr.prototype,"policyIdentifier",void 0);p([u({type:ks,repeated:"sequence",optional:!0})],Zr.prototype,"policyQualifiers",void 0);var Jr=$o=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,$o.prototype)}};Jr=$o=p([b({type:v.Sequence,itemType:Zr})],Jr);var Wo,on=`${ne}.31`;var gl=class extends Zi{toJSON(){let e=[],t=this.toNumber();return t&256&&e.push("aACompromise"),t&8&&e.push("affiliationChanged"),t&4&&e.push("cACompromise"),t&64&&e.push("certificateHold"),t&32&&e.push("cessationOfOperation"),t&2&&e.push("keyCompromise"),t&128&&e.push("privilegeWithdrawn"),t&16&&e.push("superseded"),t&1&&e.push("unused"),e}toString(){return`[${this.toJSON().join(", ")}]`}},Pt=class{fullName;nameRelativeToCRLIssuer;constructor(t={}){Object.assign(this,t)}};p([u({type:T,context:0,repeated:"sequence",implicit:!0})],Pt.prototype,"fullName",void 0);p([u({type:ft,context:1,implicit:!0})],Pt.prototype,"nameRelativeToCRLIssuer",void 0);Pt=p([b({type:v.Choice})],Pt);var fr=class{distributionPoint;reasons;cRLIssuer;constructor(e={}){Object.assign(this,e)}};p([u({type:Pt,context:0,optional:!0})],fr.prototype,"distributionPoint",void 0);p([u({type:gl,context:1,optional:!0,implicit:!0})],fr.prototype,"reasons",void 0);p([u({type:T,context:2,optional:!0,repeated:"sequence",implicit:!0})],fr.prototype,"cRLIssuer",void 0);var lr=Wo=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,Wo.prototype)}};lr=Wo=p([b({type:v.Sequence,itemType:fr})],lr);var Ko,an=`${ne}.37`,Yr=Ko=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,Ko.prototype)}};Yr=Ko=p([b({type:v.Sequence,itemType:d.ObjectIdentifier})],Yr);var bp=`${an}.0`,Go=`${Nt}.1`,qo=`${Nt}.2`,Fo=`${Nt}.3`,zo=`${Nt}.4`,Xo=`${Nt}.8`,Jo=`${Nt}.9`;var Zo,Ns=`${ne}.18`,Yo=Zo=class extends ce{constructor(t){super(t),Object.setPrototypeOf(this,Zo.prototype)}};Yo=Zo=p([b({type:v.Sequence})],Yo);var cn=`${ne}.15`;var un=class extends Zi{toJSON(){let e=this.toNumber(),t=[];return e&64&&t.push("crlSign"),e&8&&t.push("dataEncipherment"),e&256&&t.push("decipherOnly"),e&1&&t.push("digitalSignature"),e&128&&t.push("encipherOnly"),e&16&&t.push("keyAgreement"),e&32&&t.push("keyCertSign"),e&4&&t.push("keyEncipherment"),e&2&&t.push("nonRepudiation"),t}toString(){return`[${this.toJSON().join(", ")}]`}};var Qo,fn=`${ne}.17`,ln=Qo=class extends ce{constructor(t){super(t),Object.setPrototypeOf(this,Qo.prototype)}};ln=Qo=p([b({type:v.Sequence})],ln);var Qr=`${ne}.14`,dr=class extends zr{};function C(e,t,r,i){var n=arguments.length,s=n<3?t:i===null?i=Object.getOwnPropertyDescriptor(t,r):i,o;if(typeof Reflect=="object"&&typeof Reflect.decorate=="function")s=Reflect.decorate(e,t,r,i);else for(var a=e.length-1;a>=0;a--)(o=e[a])&&(s=(n<3?o(s):n>3?o(t,r,s):o(t,r))||s);return n>3&&s&&Object.defineProperty(t,r,s),s}var Os=class{issuer=new G;serialNumber=new ArrayBuffer(0);constructor(e={}){Object.assign(this,e)}};C([u({type:G})],Os.prototype,"issuer",void 0);C([u({type:d.Integer,converter:te})],Os.prototype,"serialNumber",void 0);var hr=class{subjectKeyIdentifier;issuerAndSerialNumber;constructor(t={}){Object.assign(this,t)}};C([u({type:dr,context:0,implicit:!0})],hr.prototype,"subjectKeyIdentifier",void 0);C([u({type:Os})],hr.prototype,"issuerAndSerialNumber",void 0);hr=C([b({type:v.Choice})],hr);var na=(function(e){return e[e.v0=0]="v0",e[e.v1=1]="v1",e[e.v2=2]="v2",e[e.v3=3]="v3",e[e.v4=4]="v4",e[e.v5=5]="v5",e})({}),Tt=class extends w{};Tt=C([b({type:v.Sequence})],Tt);var ei=class extends w{};ei=C([b({type:v.Sequence})],ei);var ea=class extends w{};ea=C([b({type:v.Sequence})],ea);var ta=class extends w{};ta=C([b({type:v.Sequence})],ta);var ra=class extends w{};ra=C([b({type:v.Sequence})],ra);var ia=class extends w{};ia=C([b({type:v.Sequence})],ia);var Dt=class{attrType="";attrValues=[];constructor(e={}){Object.assign(this,e)}};C([u({type:d.ObjectIdentifier})],Dt.prototype,"attrType",void 0);C([u({type:d.Any,repeated:"set"})],Dt.prototype,"attrValues",void 0);var sa,$e=class{version=0;sid=new hr;digestAlgorithm=new Tt;signedAttrs;signedAttrsRaw;signatureAlgorithm=new ei;signature=new K;unsignedAttrs;constructor(e={}){Object.assign(this,e)}};C([u({type:d.Integer})],$e.prototype,"version",void 0);C([u({type:hr})],$e.prototype,"sid",void 0);C([u({type:Tt})],$e.prototype,"digestAlgorithm",void 0);C([u({type:Dt,repeated:"set",context:0,implicit:!0,optional:!0,raw:!0})],$e.prototype,"signedAttrs",void 0);C([u({type:ei})],$e.prototype,"signatureAlgorithm",void 0);C([u({type:K})],$e.prototype,"signature",void 0);C([u({type:Dt,repeated:"set",context:1,implicit:!0,optional:!0})],$e.prototype,"unsignedAttrs",void 0);var ti=sa=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,sa.prototype)}};ti=sa=C([b({type:v.Set,itemType:$e})],ti);function D(e,t,r,i){var n=arguments.length,s=n<3?t:i===null?i=Object.getOwnPropertyDescriptor(t,r):i,o;if(typeof Reflect=="object"&&typeof Reflect.decorate=="function")s=Reflect.decorate(e,t,r,i);else for(var a=e.length-1;a>=0;a--)(o=e[a])&&(s=(n<3?o(s):n>3?o(t,r,s):o(t,r))||s);return n>3&&s&&Object.defineProperty(t,r,s),s}var pr=class{issuer=new ce;serial=new ArrayBuffer(0);issuerUID;constructor(e={}){Object.assign(this,e)}};D([u({type:ce})],pr.prototype,"issuer",void 0);D([u({type:d.Integer,converter:te})],pr.prototype,"serial",void 0);D([u({type:d.BitString,optional:!0})],pr.prototype,"issuerUID",void 0);var jt=class{digestedObjectType=0;otherObjectTypeID;digestAlgorithm=new w;objectDigest=new ArrayBuffer(0);constructor(e={}){Object.assign(this,e)}};D([u({type:d.Enumerated})],jt.prototype,"digestedObjectType",void 0);D([u({type:d.ObjectIdentifier,optional:!0})],jt.prototype,"otherObjectTypeID",void 0);D([u({type:w})],jt.prototype,"digestAlgorithm",void 0);D([u({type:d.BitString})],jt.prototype,"objectDigest",void 0);var dn=class{issuerName;baseCertificateID;objectDigestInfo;constructor(e={}){Object.assign(this,e)}};D([u({type:ce,optional:!0})],dn.prototype,"issuerName",void 0);D([u({type:pr,context:0,implicit:!0,optional:!0})],dn.prototype,"baseCertificateID",void 0);D([u({type:jt,context:1,implicit:!0,optional:!0})],dn.prototype,"objectDigestInfo",void 0);var mr=class{v1Form;v2Form;constructor(t={}){Object.assign(this,t)}};D([u({type:T,repeated:"sequence"})],mr.prototype,"v1Form",void 0);D([u({type:dn,context:0,implicit:!0})],mr.prototype,"v2Form",void 0);mr=D([b({type:v.Choice})],mr);var hn=class{notBeforeTime=new Date;notAfterTime=new Date;constructor(e={}){Object.assign(this,e)}};D([u({type:d.GeneralizedTime})],hn.prototype,"notBeforeTime",void 0);D([u({type:d.GeneralizedTime})],hn.prototype,"notAfterTime",void 0);var ri=class{baseCertificateID;entityName;objectDigestInfo;constructor(e={}){Object.assign(this,e)}};D([u({type:pr,implicit:!0,context:0,optional:!0})],ri.prototype,"baseCertificateID",void 0);D([u({type:ce,implicit:!0,context:1,optional:!0})],ri.prototype,"entityName",void 0);D([u({type:jt,implicit:!0,context:2,optional:!0})],ri.prototype,"objectDigestInfo",void 0);var Pe=class{version=1;holder=new ri;issuer=new mr;signature=new w;serialNumber=new ArrayBuffer(0);attrCertValidityPeriod=new hn;attributes=[];issuerUniqueID;extensions;constructor(e={}){Object.assign(this,e)}};D([u({type:d.Integer})],Pe.prototype,"version",void 0);D([u({type:ri})],Pe.prototype,"holder",void 0);D([u({type:mr})],Pe.prototype,"issuer",void 0);D([u({type:w})],Pe.prototype,"signature",void 0);D([u({type:d.Integer,converter:te})],Pe.prototype,"serialNumber",void 0);D([u({type:hn})],Pe.prototype,"attrCertValidityPeriod",void 0);D([u({type:Qe,repeated:"sequence"})],Pe.prototype,"attributes",void 0);D([u({type:d.BitString,optional:!0})],Pe.prototype,"issuerUniqueID",void 0);D([u({type:Ie,optional:!0})],Pe.prototype,"extensions",void 0);var ii=class{acinfo=new Pe;signatureAlgorithm=new w;signatureValue=new ArrayBuffer(0);constructor(e={}){Object.assign(this,e)}};D([u({type:Pe})],ii.prototype,"acinfo",void 0);D([u({type:w})],ii.prototype,"signatureAlgorithm",void 0);D([u({type:d.BitString})],ii.prototype,"signatureValue",void 0);var Ap=`${cr}.4`,Sp=`${cr}.6`,wp=`${cr}.10`,_p=`${ne}.55`,ni=`${et}.10`,Ep=`${ni}.1`,Cp=`${ni}.2`,Ip=`${ni}.3`,xp=`${ni}.4`,Bp=`${ni}.6`,Rs="2.5.4",kp=`${Rs}.72`;var oa,Ps=class{otherCertFormat="";otherCert=new ArrayBuffer(0);constructor(e={}){Object.assign(this,e)}};C([u({type:d.ObjectIdentifier})],Ps.prototype,"otherCertFormat",void 0);C([u({type:d.Any})],Ps.prototype,"otherCert",void 0);var ht=class{certificate;v2AttrCert;other;constructor(t={}){Object.assign(this,t)}};C([u({type:Re})],ht.prototype,"certificate",void 0);C([u({type:ii,context:2,implicit:!0})],ht.prototype,"v2AttrCert",void 0);C([u({type:Ps,context:3,implicit:!0})],ht.prototype,"other",void 0);ht=C([b({type:v.Choice})],ht);var gr=oa=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,oa.prototype)}};gr=oa=C([b({type:v.Set,itemType:ht})],gr);var Te=class{contentType="";content=new ArrayBuffer(0);constructor(e={}){Object.assign(this,e)}};C([u({type:d.ObjectIdentifier})],Te.prototype,"contentType",void 0);C([u({type:d.Any,context:0})],Te.prototype,"content",void 0);var Lt=class{single;any;constructor(t={}){Object.assign(this,t)}};C([u({type:K})],Lt.prototype,"single",void 0);C([u({type:d.Any})],Lt.prototype,"any",void 0);Lt=C([b({type:v.Choice})],Lt);var si=class{eContentType="";eContent;constructor(e={}){Object.assign(this,e)}};C([u({type:d.ObjectIdentifier})],si.prototype,"eContentType",void 0);C([u({type:Lt,context:0,optional:!0})],si.prototype,"eContent",void 0);var aa,vl=`${et}.16`,q2=`${vl}.2`,F2=`${vl}.4`,ca=class{otherRevInfoFormat="";otherRevInfo=new ArrayBuffer(0);constructor(e={}){Object.assign(this,e)}};C([u({type:d.ObjectIdentifier})],ca.prototype,"otherRevInfoFormat",void 0);C([u({type:d.Any})],ca.prototype,"otherRevInfo",void 0);var pn=class{crl;other;constructor(t={}){Object.assign(this,t)}};C([u({type:Rt})],pn.prototype,"crl",void 0);C([u({type:ca,context:1,implicit:!0})],pn.prototype,"other",void 0);pn=C([b({type:v.Choice})],pn);var Ts=aa=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,aa.prototype)}};Ts=aa=C([b({type:v.Set,itemType:pn})],Ts);var ua="1.2.840.113549.1.7.1",mn="1.2.840.113549.1.7.2";var yr="2.16.840.1.101.3.4.1",Op=`${yr}.2`,Rp=`${yr}.22`,Pp=`${yr}.42`,Tp=`${yr}.5`,Dp=`${yr}.25`,jp=`${yr}.45`;var la,gn=la=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,la.prototype)}};gn=la=C([b({type:v.Set,itemType:Tt})],gn);var We=class{version=0;digestAlgorithms=new gn;encapContentInfo=new si;certificates;crls;signerInfos=new ti;constructor(e={}){Object.assign(this,e)}};C([u({type:d.Integer})],We.prototype,"version",void 0);C([u({type:gn})],We.prototype,"digestAlgorithms",void 0);C([u({type:si})],We.prototype,"encapContentInfo",void 0);C([u({type:gr,context:0,implicit:!0,optional:!0})],We.prototype,"certificates",void 0);C([u({type:Ts,context:1,implicit:!0,optional:!0})],We.prototype,"crls",void 0);C([u({type:ti})],We.prototype,"signerInfos",void 0);var Vt="1.2.840.10045.2.1";var oi="1.2.840.10045.4.1",yn="1.2.840.10045.4.3.1",ai="1.2.840.10045.4.3.2",ci="1.2.840.10045.4.3.3",ui="1.2.840.10045.4.3.4";var Ds="1.2.840.10045.3.1.7";var js="1.3.132.0.34";var Ls="1.3.132.0.35";function vn(e){return new w({algorithm:e})}var fa=vn(oi),Lp=vn(yn),da=vn(ai),ha=vn(ci),pa=vn(ui);function J(e,t,r,i){var n=arguments.length,s=n<3?t:i===null?i=Object.getOwnPropertyDescriptor(t,r):i,o;if(typeof Reflect=="object"&&typeof Reflect.decorate=="function")s=Reflect.decorate(e,t,r,i);else for(var a=e.length-1;a>=0;a--)(o=e[a])&&(s=(n<3?o(s):n>3?o(t,r,s):o(t,r))||s);return n>3&&s&&Object.defineProperty(t,r,s),s}var bn=class{fieldType;parameters;constructor(t={}){Object.assign(this,t)}};J([u({type:d.ObjectIdentifier})],bn.prototype,"fieldType",void 0);J([u({type:d.Any})],bn.prototype,"parameters",void 0);bn=J([b({type:v.Sequence})],bn);var Vp=class extends K{};var li=class{a;b;seed;constructor(t={}){Object.assign(this,t)}};J([u({type:d.OctetString})],li.prototype,"a",void 0);J([u({type:d.OctetString})],li.prototype,"b",void 0);J([u({type:d.BitString,optional:!0})],li.prototype,"seed",void 0);li=J([b({type:v.Sequence})],li);var rt=class{version=1;fieldID;curve;base;order;cofactor;constructor(t={}){Object.assign(this,t)}};J([u({type:d.Integer})],rt.prototype,"version",void 0);J([u({type:bn})],rt.prototype,"fieldID",void 0);J([u({type:li})],rt.prototype,"curve",void 0);J([u({type:Vp})],rt.prototype,"base",void 0);J([u({type:d.Integer,converter:te})],rt.prototype,"order",void 0);J([u({type:d.Integer,optional:!0})],rt.prototype,"cofactor",void 0);rt=J([b({type:v.Sequence})],rt);var pt=class{namedCurve;implicitCurve;specifiedCurve;constructor(t={}){Object.assign(this,t)}};J([u({type:d.ObjectIdentifier})],pt.prototype,"namedCurve",void 0);J([u({type:d.Null})],pt.prototype,"implicitCurve",void 0);J([u({type:rt})],pt.prototype,"specifiedCurve",void 0);pt=J([b({type:v.Choice})],pt);var fi=class{r=new ArrayBuffer(0);s=new ArrayBuffer(0);constructor(e={}){Object.assign(this,e)}};J([u({type:d.Integer,converter:te})],fi.prototype,"r",void 0);J([u({type:d.Integer,converter:te})],fi.prototype,"s",void 0);var ye="1.2.840.113549.1.1",Ke=`${ye}.1`,Hp=`${ye}.7`,ma=`${ye}.9`,mt=`${ye}.10`,ga=`${ye}.2`,ya=`${ye}.4`,vr=`${ye}.5`,An=`${ye}.14`;var br=`${ye}.11`,Ar=`${ye}.12`,Sr=`${ye}.13`,va=`${ye}.15`,ba=`${ye}.16`,Mt="1.3.14.3.2.26",Sn="2.16.840.1.101.3.4.2.4",Ht="2.16.840.1.101.3.4.2.1",Ut="2.16.840.1.101.3.4.2.2",$t="2.16.840.1.101.3.4.2.3",Aa="2.16.840.1.101.3.4.2.5",Sa="2.16.840.1.101.3.4.2.6",wa="1.2.840.113549.2.2",_a="1.2.840.113549.2.5",wr=`${ye}.8`;function ue(e){return new w({algorithm:e,parameters:null})}var fw=ue(wa),dw=ue(_a),wn=ue(Mt),hw=ue(Sn),pw=ue(Ht),mw=ue(Ut),gw=ue($t),yw=ue(Aa),vw=ue(Sa),Al=new w({algorithm:wr,parameters:A.serialize(wn)}),bw=new w({algorithm:ma,parameters:A.serialize(nr.toASN(new Uint8Array([218,57,163,238,94,107,75,13,50,85,191,239,149,96,24,144,175,216,7,9]).buffer))}),Aw=ue(Ke),Sw=ue(ga),ww=ue(ya),_w=ue(vr),Ew=ue(An),Cw=ue(br),Iw=ue(Ar),xw=ue(Sr),Bw=ue(va),kw=ue(ba);function Ge(e,t,r,i){var n=arguments.length,s=n<3?t:i===null?i=Object.getOwnPropertyDescriptor(t,r):i,o;if(typeof Reflect=="object"&&typeof Reflect.decorate=="function")s=Reflect.decorate(e,t,r,i);else for(var a=e.length-1;a>=0;a--)(o=e[a])&&(s=(n<3?o(s):n>3?o(t,r,s):o(t,r))||s);return n>3&&s&&Object.defineProperty(t,r,s),s}var gt=class{hashAlgorithm=new w(wn);maskGenAlgorithm=new w({algorithm:wr,parameters:A.serialize(wn)});saltLength=20;trailerField=1;constructor(e={}){Object.assign(this,e)}};Ge([u({type:w,context:0,defaultValue:wn})],gt.prototype,"hashAlgorithm",void 0);Ge([u({type:w,context:1,defaultValue:Al})],gt.prototype,"maskGenAlgorithm",void 0);Ge([u({type:d.Integer,context:2,defaultValue:20})],gt.prototype,"saltLength",void 0);Ge([u({type:d.Integer,context:3,defaultValue:1})],gt.prototype,"trailerField",void 0);var Up=new w({algorithm:mt,parameters:A.serialize(new gt)});var di=class{digestAlgorithm=new w;digest=new K;constructor(e={}){Object.assign(this,e)}};Ge([u({type:w})],di.prototype,"digestAlgorithm",void 0);Ge([u({type:K})],di.prototype,"digest",void 0);var _n=class{modulus=new ArrayBuffer(0);publicExponent=new ArrayBuffer(0);constructor(e={}){Object.assign(this,e)}};Ge([u({type:d.Integer,converter:te})],_n.prototype,"modulus",void 0);Ge([u({type:d.Integer,converter:te})],_n.prototype,"publicExponent",void 0);function Ea(e,t,r,i){var n=arguments.length,s=n<3?t:i===null?i=Object.getOwnPropertyDescriptor(t,r):i,o;if(typeof Reflect=="object"&&typeof Reflect.decorate=="function")s=Reflect.decorate(e,t,r,i);else for(var a=e.length-1;a>=0;a--)(o=e[a])&&(s=(n<3?o(s):n>3?o(t,r,s):o(t,r))||s);return n>3&&s&&Object.defineProperty(t,r,s),s}var Ca=class extends K{},En=class{encryptionAlgorithm=new w;encryptedData=new Ca;constructor(e={}){Object.assign(this,e)}};Ea([u({type:w})],En.prototype,"encryptionAlgorithm",void 0);Ea([u({type:Ca})],En.prototype,"encryptedData",void 0);var ve="2.16.840.1.101.3.4.3",hi=`${ve}.17`,pi=`${ve}.18`,mi=`${ve}.19`,gi=`${ve}.20`,yi=`${ve}.21`,vi=`${ve}.22`,bi=`${ve}.23`,Ai=`${ve}.24`,Si=`${ve}.25`,wi=`${ve}.26`,_i=`${ve}.27`,Ei=`${ve}.28`,Ci=`${ve}.29`,Ii=`${ve}.30`,xi=`${ve}.31`;var Ia;(function(e){e[e.Transient=0]="Transient",e[e.Singleton=1]="Singleton",e[e.ResolutionScoped=2]="ResolutionScoped",e[e.ContainerScoped=3]="ContainerScoped"})(Ia||(Ia={}));var fe=Ia;var xa=function(e,t){return xa=Object.setPrototypeOf||{__proto__:[]}instanceof Array&&function(r,i){r.__proto__=i}||function(r,i){for(var n in i)i.hasOwnProperty(n)&&(r[n]=i[n])},xa(e,t)};function Cn(e,t){xa(e,t);function r(){this.constructor=e}e.prototype=t===null?Object.create(t):(r.prototype=t.prototype,new r)}function Sl(e,t,r,i){function n(s){return s instanceof r?s:new r(function(o){o(s)})}return new(r||(r=Promise))(function(s,o){function a(f){try{l(i.next(f))}catch(g){o(g)}}function c(f){try{l(i.throw(f))}catch(g){o(g)}}function l(f){f.done?s(f.value):n(f.value).then(a,c)}l((i=i.apply(e,t||[])).next())})}function wl(e,t){var r={label:0,sent:function(){if(s[0]&1)throw s[1];return s[1]},trys:[],ops:[]},i,n,s,o;return o={next:a(0),throw:a(1),return:a(2)},typeof Symbol=="function"&&(o[Symbol.iterator]=function(){return this}),o;function a(l){return function(f){return c([l,f])}}function c(l){if(i)throw new TypeError("Generator is already executing.");for(;r;)try{if(i=1,n&&(s=l[0]&2?n.return:l[0]?n.throw||((s=n.return)&&s.call(n),0):n.next)&&!(s=s.call(n,l[1])).done)return s;switch(n=0,s&&(l=[l[0]&2,s.value]),l[0]){case 0:case 1:s=l;break;case 4:return r.label++,{value:l[1],done:!1};case 5:r.label++,n=l[1],l=[0];continue;case 7:l=r.ops.pop(),r.trys.pop();continue;default:if(s=r.trys,!(s=s.length>0&&s[s.length-1])&&(l[0]===6||l[0]===2)){r=0;continue}if(l[0]===3&&(!s||l[1]>s[0]&&l[1]<s[3])){r.label=l[1];break}if(l[0]===6&&r.label<s[1]){r.label=s[1],s=l;break}if(s&&r.label<s[2]){r.label=s[2],r.ops.push(l);break}s[2]&&r.ops.pop(),r.trys.pop();continue}l=t.call(e,r)}catch(f){l=[6,f],n=0}finally{i=s=0}if(l[0]&5)throw l[1];return{value:l[0]?l[1]:void 0,done:!0}}}function In(e){var t=typeof Symbol=="function"&&Symbol.iterator,r=t&&e[t],i=0;if(r)return r.call(e);if(e&&typeof e.length=="number")return{next:function(){return e&&i>=e.length&&(e=void 0),{value:e&&e[i++],done:!e}}};throw new TypeError(t?"Object is not iterable.":"Symbol.iterator is not defined.")}function Bi(e,t){var r=typeof Symbol=="function"&&e[Symbol.iterator];if(!r)return e;var i=r.call(e),n,s=[],o;try{for(;(t===void 0||t-- >0)&&!(n=i.next()).done;)s.push(n.value)}catch(a){o={error:a}}finally{try{n&&!n.done&&(r=i.return)&&r.call(i)}finally{if(o)throw o.error}}return s}function it(){for(var e=[],t=0;t<arguments.length;t++)e=e.concat(Bi(arguments[t]));return e}var Gp="injectionTokens";function Ba(e){var t=Reflect.getMetadata("design:paramtypes",e)||[],r=Reflect.getOwnMetadata(Gp,e)||{};return Object.keys(r).forEach(function(i){t[+i]=r[i]}),t}function xn(e){return!!e.useClass}function ki(e){return!!e.useFactory}var Vs=(function(){function e(t){this.wrap=t,this.reflectMethods=["get","getPrototypeOf","setPrototypeOf","getOwnPropertyDescriptor","defineProperty","has","set","deleteProperty","apply","construct","ownKeys"]}return e.prototype.createProxy=function(t){var r=this,i={},n=!1,s,o=function(){return n||(s=t(r.wrap()),n=!0),s};return new Proxy(i,this.createHandler(o))},e.prototype.createHandler=function(t){var r={},i=function(n){r[n]=function(){for(var s=[],o=0;o<arguments.length;o++)s[o]=arguments[o];s[0]=t();var a=Reflect[n];return a.apply(void 0,it(s))}};return this.reflectMethods.forEach(i),r},e})();function Wt(e){return typeof e=="string"||typeof e=="symbol"}function ka(e){return typeof e=="object"&&"token"in e&&"multiple"in e}function Ms(e){return typeof e=="object"&&"token"in e&&"transform"in e}function _l(e){return typeof e=="function"||e instanceof Vs}function _r(e){return!!e.useToken}function Er(e){return e.useValue!=null}function El(e){return xn(e)||Er(e)||_r(e)||ki(e)}var qp=(function(){function e(){this._registryMap=new Map}return e.prototype.entries=function(){return this._registryMap.entries()},e.prototype.getAll=function(t){return this.ensure(t),this._registryMap.get(t)},e.prototype.get=function(t){this.ensure(t);var r=this._registryMap.get(t);return r[r.length-1]||null},e.prototype.set=function(t,r){this.ensure(t),this._registryMap.get(t).push(r)},e.prototype.setAll=function(t,r){this._registryMap.set(t,r)},e.prototype.has=function(t){return this.ensure(t),this._registryMap.get(t).length>0},e.prototype.clear=function(){this._registryMap.clear()},e.prototype.ensure=function(t){this._registryMap.has(t)||this._registryMap.set(t,[])},e})(),Bn=qp;var Fp=(function(e){Cn(t,e);function t(){return e!==null&&e.apply(this,arguments)||this}return t})(Bn),Cl=Fp;var zp=(function(){function e(){this.scopedResolutions=new Map}return e})(),kn=zp;function Xp(e,t){if(e===null)return"at position #"+t;var r=e.split(",")[t].trim();return'"'+r+'" at position #'+t}function Jp(e,t,r){return r===void 0&&(r="    "),it([e],t.message.split(`
`).map(function(i){return r+i})).join(`
`)}function Na(e,t,r){var i=Bi(e.toString().match(/constructor\(([\w, ]+)\)/)||[],2),n=i[1],s=n===void 0?null:n,o=Xp(s,t);return Jp("Cannot inject the dependency "+o+' of "'+e.name+'" constructor. Reason:',r)}function Il(e){if(typeof e.dispose!="function")return!1;var t=e.dispose;return!(t.length>0)}var Zp=(function(e){Cn(t,e);function t(){return e!==null&&e.apply(this,arguments)||this}return t})(Bn);var Yp=(function(e){Cn(t,e);function t(){return e!==null&&e.apply(this,arguments)||this}return t})(Bn);var Qp=(function(){function e(){this.preResolution=new Zp,this.postResolution=new Yp}return e})(),xl=Qp;var Oa=new Map,em=(function(){function e(t){this.parent=t,this._registry=new Cl,this.interceptors=new xl,this.disposed=!1,this.disposables=new Set}return e.prototype.register=function(t,r,i){i===void 0&&(i={lifecycle:fe.Transient}),this.ensureNotDisposed();var n;if(El(r)?n=r:n={useClass:r},_r(n))for(var s=[t],o=n;o!=null;){var a=o.useToken;if(s.includes(a))throw new Error("Token registration cycle detected! "+it(s,[a]).join(" -> "));s.push(a);var c=this._registry.get(a);c&&_r(c.provider)?o=c.provider:o=null}if((i.lifecycle===fe.Singleton||i.lifecycle==fe.ContainerScoped||i.lifecycle==fe.ResolutionScoped)&&(Er(n)||ki(n)))throw new Error('Cannot use lifecycle "'+fe[i.lifecycle]+'" with ValueProviders or FactoryProviders');return this._registry.set(t,{provider:n,options:i}),this},e.prototype.registerType=function(t,r){return this.ensureNotDisposed(),Wt(r)?this.register(t,{useToken:r}):this.register(t,{useClass:r})},e.prototype.registerInstance=function(t,r){return this.ensureNotDisposed(),this.register(t,{useValue:r})},e.prototype.registerSingleton=function(t,r){if(this.ensureNotDisposed(),Wt(t)){if(Wt(r))return this.register(t,{useToken:r},{lifecycle:fe.Singleton});if(r)return this.register(t,{useClass:r},{lifecycle:fe.Singleton});throw new Error('Cannot register a type name as a singleton without a "to" token')}var i=t;return r&&!Wt(r)&&(i=r),this.register(t,{useClass:i},{lifecycle:fe.Singleton})},e.prototype.resolve=function(t,r,i){r===void 0&&(r=new kn),i===void 0&&(i=!1),this.ensureNotDisposed();var n=this.getRegistration(t);if(!n&&Wt(t)){if(i)return;throw new Error('Attempted to resolve unregistered dependency token: "'+t.toString()+'"')}if(this.executePreResolutionInterceptor(t,"Single"),n){var s=this.resolveRegistration(n,r);return this.executePostResolutionInterceptor(t,s,"Single"),s}if(_l(t)){var s=this.construct(t,r);return this.executePostResolutionInterceptor(t,s,"Single"),s}throw new Error("Attempted to construct an undefined constructor. Could mean a circular dependency problem. Try using `delay` function.")},e.prototype.executePreResolutionInterceptor=function(t,r){var i,n;if(this.interceptors.preResolution.has(t)){var s=[];try{for(var o=In(this.interceptors.preResolution.getAll(t)),a=o.next();!a.done;a=o.next()){var c=a.value;c.options.frequency!="Once"&&s.push(c),c.callback(t,r)}}catch(l){i={error:l}}finally{try{a&&!a.done&&(n=o.return)&&n.call(o)}finally{if(i)throw i.error}}this.interceptors.preResolution.setAll(t,s)}},e.prototype.executePostResolutionInterceptor=function(t,r,i){var n,s;if(this.interceptors.postResolution.has(t)){var o=[];try{for(var a=In(this.interceptors.postResolution.getAll(t)),c=a.next();!c.done;c=a.next()){var l=c.value;l.options.frequency!="Once"&&o.push(l),l.callback(t,r,i)}}catch(f){n={error:f}}finally{try{c&&!c.done&&(s=a.return)&&s.call(a)}finally{if(n)throw n.error}}this.interceptors.postResolution.setAll(t,o)}},e.prototype.resolveRegistration=function(t,r){if(this.ensureNotDisposed(),t.options.lifecycle===fe.ResolutionScoped&&r.scopedResolutions.has(t))return r.scopedResolutions.get(t);var i=t.options.lifecycle===fe.Singleton,n=t.options.lifecycle===fe.ContainerScoped,s=i||n,o;return Er(t.provider)?o=t.provider.useValue:_r(t.provider)?o=s?t.instance||(t.instance=this.resolve(t.provider.useToken,r)):this.resolve(t.provider.useToken,r):xn(t.provider)?o=s?t.instance||(t.instance=this.construct(t.provider.useClass,r)):this.construct(t.provider.useClass,r):ki(t.provider)?o=t.provider.useFactory(this):o=this.construct(t.provider,r),t.options.lifecycle===fe.ResolutionScoped&&r.scopedResolutions.set(t,o),o},e.prototype.resolveAll=function(t,r,i){var n=this;r===void 0&&(r=new kn),i===void 0&&(i=!1),this.ensureNotDisposed();var s=this.getAllRegistrations(t);if(!s&&Wt(t)){if(i)return[];throw new Error('Attempted to resolve unregistered dependency token: "'+t.toString()+'"')}if(this.executePreResolutionInterceptor(t,"All"),s){var o=s.map(function(c){return n.resolveRegistration(c,r)});return this.executePostResolutionInterceptor(t,o,"All"),o}var a=[this.construct(t,r)];return this.executePostResolutionInterceptor(t,a,"All"),a},e.prototype.isRegistered=function(t,r){return r===void 0&&(r=!1),this.ensureNotDisposed(),this._registry.has(t)||r&&(this.parent||!1)&&this.parent.isRegistered(t,!0)},e.prototype.reset=function(){this.ensureNotDisposed(),this._registry.clear(),this.interceptors.preResolution.clear(),this.interceptors.postResolution.clear()},e.prototype.clearInstances=function(){var t,r;this.ensureNotDisposed();try{for(var i=In(this._registry.entries()),n=i.next();!n.done;n=i.next()){var s=Bi(n.value,2),o=s[0],a=s[1];this._registry.setAll(o,a.filter(function(c){return!Er(c.provider)}).map(function(c){return c.instance=void 0,c}))}}catch(c){t={error:c}}finally{try{n&&!n.done&&(r=i.return)&&r.call(i)}finally{if(t)throw t.error}}},e.prototype.createChildContainer=function(){var t,r;this.ensureNotDisposed();var i=new e(this);try{for(var n=In(this._registry.entries()),s=n.next();!s.done;s=n.next()){var o=Bi(s.value,2),a=o[0],c=o[1];c.some(function(l){var f=l.options;return f.lifecycle===fe.ContainerScoped})&&i._registry.setAll(a,c.map(function(l){return l.options.lifecycle===fe.ContainerScoped?{provider:l.provider,options:l.options}:l}))}}catch(l){t={error:l}}finally{try{s&&!s.done&&(r=n.return)&&r.call(n)}finally{if(t)throw t.error}}return i},e.prototype.beforeResolution=function(t,r,i){i===void 0&&(i={frequency:"Always"}),this.interceptors.preResolution.set(t,{callback:r,options:i})},e.prototype.afterResolution=function(t,r,i){i===void 0&&(i={frequency:"Always"}),this.interceptors.postResolution.set(t,{callback:r,options:i})},e.prototype.dispose=function(){return Sl(this,void 0,void 0,function(){var t;return wl(this,function(r){switch(r.label){case 0:return this.disposed=!0,t=[],this.disposables.forEach(function(i){var n=i.dispose();n&&t.push(n)}),[4,Promise.all(t)];case 1:return r.sent(),[2]}})})},e.prototype.getRegistration=function(t){return this.isRegistered(t)?this._registry.get(t):this.parent?this.parent.getRegistration(t):null},e.prototype.getAllRegistrations=function(t){return this.isRegistered(t)?this._registry.getAll(t):this.parent?this.parent.getAllRegistrations(t):null},e.prototype.construct=function(t,r){var i=this;if(t instanceof Vs)return t.createProxy(function(s){return i.resolve(s,r)});var n=(function(){var s=Oa.get(t);if(!s||s.length===0){if(t.length===0)return new t;throw new Error('TypeInfo not known for "'+t.name+'"')}var o=s.map(i.resolveParams(r,t));return new(t.bind.apply(t,it([void 0],o)))})();return Il(n)&&this.disposables.add(n),n},e.prototype.resolveParams=function(t,r){var i=this;return function(n,s){var o,a,c;try{return ka(n)?Ms(n)?n.multiple?(o=i.resolve(n.transform)).transform.apply(o,it([i.resolveAll(n.token,new kn,n.isOptional)],n.transformArgs)):(a=i.resolve(n.transform)).transform.apply(a,it([i.resolve(n.token,t,n.isOptional)],n.transformArgs)):n.multiple?i.resolveAll(n.token,new kn,n.isOptional):i.resolve(n.token,t,n.isOptional):Ms(n)?(c=i.resolve(n.transform,t)).transform.apply(c,it([i.resolve(n.token,t)],n.transformArgs)):i.resolve(n,t)}catch(l){throw new Error(Na(r,s,l))}}},e.prototype.ensureNotDisposed=function(){if(this.disposed)throw new Error("This container has been disposed, you cannot interact with a disposed container")},e})(),q=new em;function tm(e){return function(t){Oa.set(t,Ba(t)),e&&e.token&&(Array.isArray(e.token)?e.token.forEach(function(r){q.register(r,t)}):q.register(e.token,t))}}var nt=tm;if(typeof Reflect>"u"||!Reflect.getMetadata)throw new Error(`tsyringe requires a reflect polyfill. Please add 'import "reflect-metadata"' to the top of your entry point.`);function qe(e,t,r,i){var n=arguments.length,s=n<3?t:i===null?i=Object.getOwnPropertyDescriptor(t,r):i,o;if(typeof Reflect=="object"&&typeof Reflect.decorate=="function")s=Reflect.decorate(e,t,r,i);else for(var a=e.length-1;a>=0;a--)(o=e[a])&&(s=(n<3?o(s):n>3?o(t,r,s):o(t,r))||s);return n>3&&s&&Object.defineProperty(t,r,s),s}var Pa,Nn=Pa=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,Pa.prototype)}};Nn=Pa=qe([b({type:v.Set,itemType:Qe})],Nn);var Kt=class{version=0;subject=new G;subjectPKInfo=new ge;attributes=new Nn;constructor(e={}){Object.assign(this,e)}};qe([u({type:d.Integer})],Kt.prototype,"version",void 0);qe([u({type:G})],Kt.prototype,"subject",void 0);qe([u({type:ge})],Kt.prototype,"subjectPKInfo",void 0);qe([u({type:Nn,implicit:!0,context:0,optional:!0})],Kt.prototype,"attributes",void 0);var Cr=class{certificationRequestInfo=new Kt;certificationRequestInfoRaw;signatureAlgorithm=new w;signature=new ArrayBuffer(0);constructor(e={}){Object.assign(this,e)}};qe([u({type:Kt,raw:!0})],Cr.prototype,"certificationRequestInfo",void 0);qe([u({type:w})],Cr.prototype,"signatureAlgorithm",void 0);qe([u({type:d.BitString})],Cr.prototype,"signature",void 0);function Gt(e,t,r,i){var n=arguments.length,s=n<3?t:i===null?i=Object.getOwnPropertyDescriptor(t,r):i,o;if(typeof Reflect=="object"&&typeof Reflect.decorate=="function")s=Reflect.decorate(e,t,r,i);else for(var a=e.length-1;a>=0;a--)(o=e[a])&&(s=(n<3?o(s):n>3?o(t,r,s):o(t,r))||s);return n>3&&s&&Object.defineProperty(t,r,s),s}var On=class{mac=new di;macSalt=new K;iterations=1;constructor(e={}){Object.assign(this,e)}};Gt([u({type:di})],On.prototype,"mac",void 0);Gt([u({type:K})],On.prototype,"macSalt",void 0);Gt([u({type:d.Integer,defaultValue:1})],On.prototype,"iterations",void 0);var Ni=class{version=3;authSafe=new Te;macData;constructor(e={}){Object.assign(this,e)}};Gt([u({type:d.Integer})],Ni.prototype,"version",void 0);Gt([u({type:Te})],Ni.prototype,"authSafe",void 0);Gt([u({type:On,optional:!0})],Ni.prototype,"macData",void 0);function M(e,t,r,i){var n=arguments.length,s=n<3?t:i===null?i=Object.getOwnPropertyDescriptor(t,r):i,o;if(typeof Reflect=="object"&&typeof Reflect.decorate=="function")s=Reflect.decorate(e,t,r,i);else for(var a=e.length-1;a>=0;a--)(o=e[a])&&(s=(n<3?o(s):n>3?o(t,r,s):o(t,r))||s);return n>3&&s&&Object.defineProperty(t,r,s),s}var Ta,Da,ja,Q="1.2.840.113549.1.9",qC=`${Q}.0`,Ul=`${Q}.24`,Pn=`${Q}.25`,$l=`${Q}.26`,Wl=`${Q}.27`,FC=`${Ul}.1`,zC=`${Ul}.2`,XC=`${Q}.1`,JC=`${Q}.2`,ZC=`${Q}.3`,YC=`${Q}.4`,QC=`${Q}.5`,eI=`${Q}.6`,Ka=`${Q}.7`,tI=`${Q}.8`,rI=`${Q}.9`,iI=`${Q}.13`,Tn=`${Q}.14`,nI=`${Q}.15`,sI=`${Q}.20`,oI=`${Q}.21`;var aI=`${Pn}.1`,cI=`${Pn}.2`,uI=`${Pn}.3`,lI=`${Pn}.4`,fI=`${Pn}.5`,Dn="1.3.6.1.5.5.7.9",dI=`${Dn}.1`,hI=`${Dn}.2`,pI=`${Dn}.3`,mI=`${Dn}.4`,gI=`${Dn}.5`,yI=`${$l}.1`,vI=`${$l}.2`,bI=`${Wl}.1`,AI=`${Wl}.2`,SI=`${Q}.16`,wI=`${Q}.22`,_I=`${Q}.23`,EI=`${Rs}.65`,Hs=class extends re{ia5String;constructor(t={}){super(t)}toString(){return{}.toString(),this.ia5String||super.toString()}};M([u({type:d.IA5String})],Hs.prototype,"ia5String",void 0);Hs=M([b({type:v.Choice})],Hs);var Bl=class extends Te{};Bl=M([b({type:v.Sequence})],Bl);var kl=class extends Ni{};kl=M([b({type:v.Sequence})],kl);var Nl=class extends En{};Nl=M([b({type:v.Sequence})],Nl);var La=class{value;constructor(t=""){this.value=t}toString(){return this.value}};M([u({type:d.IA5String})],La.prototype,"value",void 0);La=M([b({type:v.Choice})],La);var Ol=class extends Hs{};Ol=M([b({type:v.Choice})],Ol);var Rl=class extends re{};Rl=M([b({type:v.Choice})],Rl);var Va=class{value;constructor(t=new Date){this.value=t}};M([u({type:d.GeneralizedTime})],Va.prototype,"value",void 0);Va=M([b({type:v.Choice})],Va);var Pl=class extends re{};Pl=M([b({type:v.Choice})],Pl);var Ma=class{value;constructor(t="M"){this.value=t}toString(){return this.value}};M([u({type:d.PrintableString})],Ma.prototype,"value",void 0);Ma=M([b({type:v.Choice})],Ma);var Us=class{value;constructor(t=""){this.value=t}toString(){return this.value}};M([u({type:d.PrintableString})],Us.prototype,"value",void 0);Us=M([b({type:v.Choice})],Us);var Tl=class extends Us{};Tl=M([b({type:v.Choice})],Tl);var Dl=class extends re{};Dl=M([b({type:v.Choice})],Dl);var Ha=class{value;constructor(t=""){this.value=t}toString(){return this.value}};M([u({type:d.ObjectIdentifier})],Ha.prototype,"value",void 0);Ha=M([b({type:v.Choice})],Ha);var jl=class extends ie{};jl=M([b({type:v.Choice})],jl);var Ua=class{value;constructor(t=0){this.value=t}toString(){return this.value.toString()}};M([u({type:d.Integer})],Ua.prototype,"value",void 0);Ua=M([b({type:v.Choice})],Ua);var Ll=class extends $e{};Ll=M([b({type:v.Sequence})],Ll);var Rn=class extends re{};Rn=M([b({type:v.Choice})],Rn);var Vl=Ta=class extends Ie{constructor(t){super(t),Object.setPrototypeOf(this,Ta.prototype)}};Vl=Ta=M([b({type:v.Sequence})],Vl);var Ml=Da=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,Da.prototype)}};Ml=Da=M([b({type:v.Set,itemType:Dt})],Ml);var $a=class{value;constructor(t=""){this.value=t}toString(){return this.value}};M([u({type:d.BmpString})],$a.prototype,"value",void 0);$a=M([b({type:v.Choice})],$a);var Wa=class extends w{};Wa=M([b({type:v.Sequence})],Wa);var Hl=ja=class extends ${constructor(t){super(t),Object.setPrototypeOf(this,ja.prototype)}};Hl=ja=M([b({type:v.Sequence,itemType:Wa})],Hl);var Kl,kf=class jn{static{Kl=Symbol.toStringTag}static{this.DEFAULT="default"}static isCryptoKeyPair(t){return t&&t.privateKey&&t.publicKey}static isCryptoKey(t){return t&&t.usages&&t.type&&t.algorithm&&t.extractable!==void 0}constructor(){this.items=new Map,this[Kl]="CryptoProvider",typeof self<"u"&&typeof crypto<"u"?this.set(jn.DEFAULT,crypto):typeof global<"u"&&global.crypto&&global.crypto.subtle&&this.set(jn.DEFAULT,global.crypto)}clear(){this.items.clear()}delete(t){return this.items.delete(t)}forEach(t,r){return this.items.forEach(t,r)}has(t){return this.items.has(t)}get size(){return this.items.size}entries(){return this.items.entries()}keys(){return this.items.keys()}values(){return this.items.values()}[Symbol.iterator](){return this.items[Symbol.iterator]()}get(t=jn.DEFAULT){let r=this.items.get(t.toLowerCase());if(!r)throw new Error(`Cannot get Crypto by name '${t}'`);return r}set(t,r){if(typeof t=="string"){if(!r)throw new TypeError("Argument 'value' is required");this.items.set(t.toLowerCase(),r)}else this.items.set(jn.DEFAULT,t);return this}},we=new kf,Fe={allowPrefix:!1,allowOddLength:!0,separators:[" ","	",`
`,"\r"]};function cm(e){let t=1;if((e[0]&31)===31)for(;e[t++]&128;);let r=e[t++];if(r===128)return;if(r<128)return t+r;let i=0;for(let n=0;n<(r&127);n++)i=i*256+e[t++];return t+i}function Nf(e){let t=_(e),r=cm(t);if(r!==void 0&&r!==t.byteLength)throw new Error(`Unexpected data after the ASN.1 structure: ${t.byteLength-r} trailing bytes`)}var ze={berOptions:{maxDepth:1/0,maxNodes:1/0,maxContentLength:1/0}};function um(e){let t=_(e);return t.length>1&&t[0]===0&&t[1]>127&&(t=t.slice(1)),O.encode(t)}var xr="crypto.algorithm",lm=class{getAlgorithms(){return q.resolveAll(xr)}toAsnAlgorithm(e){let t={...e};t.hash&&typeof t.hash=="string"&&(t.hash={name:t.hash});for(let r of this.getAlgorithms()){let i=r.toAsnAlgorithm(t);if(i)return i}if(/^[0-9.]+$/.test(e.name)){let r=new w({algorithm:e.name});return"parameters"in e&&(r.parameters=e.parameters),r}throw new Error("Cannot convert WebCrypto algorithm to ASN.1 algorithm")}toWebAlgorithm(e){for(let t of this.getAlgorithms()){let r=t.toWebAlgorithm(e);if(r)return r}return{name:e.algorithm,parameters:e.parameters}}},Ri="crypto.algorithmProvider";q.registerSingleton(Ri,lm);function Di(e,t,r,i){var n=arguments.length,s=n<3?t:i===null?i=Object.getOwnPropertyDescriptor(t,r):i,o;if(typeof Reflect=="object"&&typeof Reflect.decorate=="function")s=Reflect.decorate(e,t,r,i);else for(var a=e.length-1;a>=0;a--)(o=e[a])&&(s=(n<3?o(s):n>3?o(t,r,s):o(t,r))||s);return n>3&&s&&Object.defineProperty(t,r,s),s}var Gs,_e="1.3.36.3.3.2.8.1.1",Gl=`${_e}.1`,ql=`${_e}.2`,Fl=`${_e}.3`,zl=`${_e}.4`,Xl=`${_e}.5`,Jl=`${_e}.6`,Zl=`${_e}.7`,Yl=`${_e}.8`,Ql=`${_e}.9`,ef=`${_e}.10`,tf=`${_e}.11`,rf=`${_e}.12`,nf=`${_e}.13`,sf=`${_e}.14`,of="brainpoolP160r1",af="brainpoolP160t1",cf="brainpoolP192r1",uf="brainpoolP192t1",lf="brainpoolP224r1",ff="brainpoolP224t1",df="brainpoolP256r1",hf="brainpoolP256t1",pf="brainpoolP320r1",mf="brainpoolP320t1",gf="brainpoolP384r1",yf="brainpoolP384t1",vf="brainpoolP512r1",bf="brainpoolP512t1",Z="ECDSA",zs=class{static{Gs=this}static{this.SECP256K1="1.3.132.0.10"}toAsnAlgorithm(t){switch(t.name.toLowerCase()){case Z.toLowerCase():if("hash"in t)switch((typeof t.hash=="string"?t.hash:t.hash.name).toLowerCase()){case"sha-1":return fa;case"sha-256":return da;case"sha-384":return ha;case"sha-512":return pa}else if("namedCurve"in t){let r="";switch(t.namedCurve){case"P-256":r=Ds;break;case"K-256":r=Gs.SECP256K1;break;case"P-384":r=js;break;case"P-521":r=Ls;break;case of:r=Gl;break;case af:r=ql;break;case cf:r=Fl;break;case uf:r=zl;break;case lf:r=Xl;break;case ff:r=Jl;break;case df:r=Zl;break;case hf:r=Yl;break;case pf:r=Ql;break;case mf:r=ef;break;case gf:r=tf;break;case yf:r=rf;break;case vf:r=nf;break;case bf:r=sf}if(r)return new w({algorithm:Vt,parameters:A.serialize(new pt({namedCurve:r}))})}}return null}toWebAlgorithm(t){switch(t.algorithm){case oi:return{name:Z,hash:{name:"SHA-1"}};case ai:return{name:Z,hash:{name:"SHA-256"}};case ci:return{name:Z,hash:{name:"SHA-384"}};case ui:return{name:Z,hash:{name:"SHA-512"}};case Vt:if(!t.parameters)throw new TypeError("Cannot get required parameters from EC algorithm");switch(A.parse(t.parameters,pt).namedCurve){case Ds:return{name:Z,namedCurve:"P-256"};case Gs.SECP256K1:return{name:Z,namedCurve:"K-256"};case js:return{name:Z,namedCurve:"P-384"};case Ls:return{name:Z,namedCurve:"P-521"};case Gl:return{name:Z,namedCurve:of};case ql:return{name:Z,namedCurve:af};case Fl:return{name:Z,namedCurve:cf};case zl:return{name:Z,namedCurve:uf};case Xl:return{name:Z,namedCurve:lf};case Jl:return{name:Z,namedCurve:ff};case Zl:return{name:Z,namedCurve:df};case Yl:return{name:Z,namedCurve:hf};case Ql:return{name:Z,namedCurve:pf};case ef:return{name:Z,namedCurve:mf};case tf:return{name:Z,namedCurve:gf};case rf:return{name:Z,namedCurve:yf};case nf:return{name:Z,namedCurve:vf};case sf:return{name:Z,namedCurve:bf}}}return null}};zs=Gs=Di([nt()],zs);q.registerSingleton(xr,zs);var Af=Symbol("name"),Sf=Symbol("value"),V=class{static{this.NAME=Af}static{this.VALUE=Sf}constructor(e,t={},r=""){this[Af]=e,this[Sf]=r;for(let i in t)this[i]=t[i]}},fm=class{static toTextObject(e){let t=new V("Algorithm Identifier",{},Jt.toString(e.algorithm));if(e.parameters)if(e.algorithm===Vt){let r=new zs().toWebAlgorithm(e);r&&"namedCurve"in r?t["Named Curve"]=r.namedCurve:t.Parameters=e.parameters}else t.Parameters=e.parameters;return t}},Jt=class{static{this.items={[Mt]:"sha1",[Sn]:"sha224",[Ht]:"sha256",[Ut]:"sha384",[$t]:"sha512",[Ke]:"rsaEncryption",[vr]:"sha1WithRSAEncryption",[An]:"sha224WithRSAEncryption",[br]:"sha256WithRSAEncryption",[Ar]:"sha384WithRSAEncryption",[Sr]:"sha512WithRSAEncryption",[Vt]:"ecPublicKey",[oi]:"ecdsaWithSHA1",[yn]:"ecdsaWithSHA224",[ai]:"ecdsaWithSHA256",[ci]:"ecdsaWithSHA384",[ui]:"ecdsaWithSHA512",[hi]:"ML-DSA-44",[pi]:"ML-DSA-65",[mi]:"ML-DSA-87",[gi]:"SLH-DSA-SHA2-128s",[yi]:"SLH-DSA-SHA2-128f",[vi]:"SLH-DSA-SHA2-192s",[bi]:"SLH-DSA-SHA2-192f",[Ai]:"SLH-DSA-SHA2-256s",[Si]:"SLH-DSA-SHA2-256f",[wi]:"SLH-DSA-SHAKE-128s",[_i]:"SLH-DSA-SHAKE-128f",[Ei]:"SLH-DSA-SHAKE-192s",[Ci]:"SLH-DSA-SHAKE-192f",[Ii]:"SLH-DSA-SHAKE-256s",[xi]:"SLH-DSA-SHAKE-256f",[Go]:"TLS WWW server authentication",[qo]:"TLS WWW client authentication",[Fo]:"Code Signing",[zo]:"E-mail Protection",[Xo]:"Time Stamping",[Jo]:"OCSP Signing",[mn]:"Signed Data"}}static toString(e){let t=this.items[e];return t||e}},Pi=class{static{this.oidSerializer=Jt}static{this.algorithmSerializer=fm}static serialize(e){return this.serializeObj(e).join(`
`)}static pad(e=0){return"".padStart(2*e," ")}static serializeObj(e,t=0){let r=[],i=this.pad(t++),n="",s=e[V.VALUE];s&&(n=` ${s}`),r.push(`${i}${e[V.NAME]}:${n}`),i=this.pad(t);for(let o in e){if(typeof o=="symbol")continue;let a=e[o],c=o?`${o}: `:"";if(typeof a=="string"||typeof a=="number"||typeof a=="boolean")r.push(`${i}${c}${a}`);else if(a instanceof Date)r.push(`${i}${c}${a.toUTCString()}`);else if(Array.isArray(a))for(let l of a)l[V.NAME]=o,r.push(...this.serializeObj(l,t));else if(a instanceof V)a[V.NAME]=o,r.push(...this.serializeObj(a,t));else if(P(a))o?(r.push(`${i}${c}`),r.push(...this.serializeBufferSource(a,t+1))):r.push(...this.serializeBufferSource(a,t));else if("toTextObject"in a){let l=a.toTextObject();l[V.NAME]=o,r.push(...this.serializeObj(l,t))}else throw new TypeError("Cannot serialize data in text format. Unsupported type.")}return r}static serializeBufferSource(e,t=0){let r=this.pad(t),i=_(e),n=[];for(let s=0;s<i.length;){let o=[];for(let a=0;a<16&&s<i.length;a++){a===8&&o.push("");let c=i[s++].toString(16).padStart(2,"0");o.push(c)}n.push(`${r}${o.join(" ")}`)}return n}static serializeAlgorithm(e){return this.algorithmSerializer.toTextObject(e)}},Hn=class Of{static{this.NAME="ASN"}#e;#t;get parseOptions(){return this.#t}get rawData(){return this.#e||(this.#e=A.serialize(this.asn)),this.#e}constructor(...t){P(t[0])?(this.#t=t[2],this.asn=A.parse(t[0],t[1],t[2]),Nf(t[0]),this.#e=R(t[0]),this.onInit(this.asn)):(this.#t=t[1],this.asn=t[0],this.onInit(this.asn))}equal(t){return t instanceof Of?at(t.rawData,this.rawData):!1}toString(t="text"){switch(t){case"asn":return A.toString(this.rawData,this.#t);case"text":return Pi.serialize(this.toTextObject());case"hex":return O.encode(this.rawData);case"base64":return Me.encode(this.rawData);case"base64url":return ct.encode(this.rawData);default:throw TypeError("Argument 'format' is unsupported value")}}getTextName(){return this.constructor.NAME}toTextObject(){let t=this.toTextObjectEmpty();return t[""]=this.rawData,t}toTextObjectEmpty(t){return new V(this.getTextName(),{},t)}},Xe=class Rf extends Hn{constructor(...t){let r,i;P(t[0])?(r=R(t[0]),i=t[1]):(r=A.serialize(new Ae({extnID:t[0],critical:t[1],extnValue:new K(R(t[2]))})),i=ze),super(r,Ae,i)}onInit(t){this.type=t.extnID,this.critical=t.critical,this.value=t.extnValue.buffer}toTextObject(){let t=this.toTextObjectWithoutValue();return t[""]=this.value,t}toTextObjectWithoutValue(){let t=this.toTextObjectEmpty(this.critical?"critical":void 0);return t[V.NAME]===Rf.NAME&&(t[V.NAME]=Jt.toString(this.type)),t}},dm=[[65,90,1,32],[181,181,1,775],[192,214,1,32],[216,222,1,32],[256,302,2,1],[306,310,2,1],[313,327,2,1],[330,374,2,1],[376,376,1,-121],[377,381,2,1],[383,383,1,-268],[385,385,1,210],[386,388,2,1],[390,390,1,206],[391,391,1,1],[393,394,1,205],[395,395,1,1],[398,398,1,79],[399,399,1,202],[400,400,1,203],[401,401,1,1],[403,403,1,205],[404,404,1,207],[406,406,1,211],[407,407,1,209],[408,408,1,1],[412,412,1,211],[413,413,1,213],[415,415,1,214],[416,420,2,1],[422,422,1,218],[423,423,1,1],[425,425,1,218],[428,428,1,1],[430,430,1,218],[431,431,1,1],[433,434,1,217],[435,437,2,1],[439,439,1,219],[440,440,1,1],[444,444,1,1],[452,452,1,2],[453,453,1,1],[455,455,1,2],[456,456,1,1],[458,458,1,2],[459,475,2,1],[478,494,2,1],[497,497,1,2],[498,500,2,1],[502,502,1,-97],[503,503,1,-56],[504,542,2,1],[544,544,1,-130],[546,562,2,1],[837,837,1,116],[902,902,1,38],[904,906,1,37],[908,908,1,64],[910,911,1,63],[913,929,1,32],[931,939,1,32],[962,962,1,1],[976,976,1,-30],[977,977,1,-25],[978,978,1,-13],[979,979,1,-6],[980,980,1,-9],[981,981,1,-15],[982,982,1,-22],[984,1006,2,1],[1008,1008,1,-54],[1009,1009,1,-48],[1010,1010,1,-47],[1012,1012,1,-60],[1013,1013,1,-64],[1024,1039,1,80],[1040,1071,1,32],[1120,1152,2,1],[1162,1214,2,1],[1217,1229,2,1],[1232,1268,2,1],[1272,1272,1,1],[1280,1294,2,1],[1329,1366,1,48],[7680,7828,2,1],[7835,7835,1,-58],[7840,7928,2,1],[7944,7951,1,-8],[7960,7965,1,-8],[7976,7983,1,-8],[7992,7999,1,-8],[8008,8013,1,-8],[8025,8031,2,-8],[8040,8047,1,-8],[8120,8121,1,-8],[8122,8123,1,-74],[8126,8126,1,-7173],[8136,8139,1,-86],[8152,8153,1,-8],[8154,8155,1,-100],[8168,8169,1,-8],[8170,8171,1,-112],[8172,8172,1,-7],[8184,8185,1,-128],[8186,8187,1,-126],[8450,8450,1,-8351],[8455,8455,1,-7852],[8459,8459,1,-8355],[8460,8460,1,-8356],[8461,8461,1,-8357],[8464,8464,1,-8359],[8465,8465,1,-8360],[8466,8466,1,-8358],[8469,8469,1,-8359],[8473,8475,1,-8361],[8476,8476,1,-8362],[8477,8477,1,-8363],[8484,8484,1,-8362],[8486,8486,1,-7517],[8488,8488,1,-8366],[8490,8490,1,-8383],[8491,8491,1,-8262],[8492,8493,1,-8394],[8496,8497,1,-8395],[8499,8499,1,-8390],[8510,8510,1,-7563],[8511,8511,1,-7551],[8517,8517,1,-8417],[8544,8559,1,16],[9398,9423,1,26],[65313,65338,1,32],[66560,66597,1,40],[119808,119833,1,-119711],[119860,119885,1,-119763],[119912,119937,1,-119815],[119964,119966,2,-119867],[119967,119967,1,-119867],[119970,119970,1,-119867],[119973,119974,1,-119867],[119977,119980,1,-119867],[119982,119989,1,-119867],[120016,120041,1,-119919],[120068,120069,1,-119971],[120071,120074,1,-119971],[120077,120084,1,-119971],[120086,120092,1,-119971],[120120,120121,1,-120023],[120123,120126,1,-120023],[120128,120132,1,-120023],[120134,120134,1,-120023],[120138,120144,1,-120023],[120172,120197,1,-120075],[120224,120249,1,-120127],[120276,120301,1,-120179],[120328,120353,1,-120231],[120380,120405,1,-120283],[120432,120457,1,-120335],[120488,120504,1,-119543],[120505,120505,1,-119553],[120506,120512,1,-119543],[120531,120531,1,-119568],[120546,120562,1,-119601],[120563,120563,1,-119611],[120564,120570,1,-119601],[120589,120589,1,-119626],[120604,120620,1,-119659],[120621,120621,1,-119669],[120622,120628,1,-119659],[120647,120647,1,-119684],[120662,120678,1,-119717],[120679,120679,1,-119727],[120680,120686,1,-119717],[120705,120705,1,-119742],[120720,120736,1,-119775],[120737,120737,1,-119785],[120738,120744,1,-119775],[120763,120763,1,-119800]],hm=[[223,"ss"],[304,"i\u0307"],[329,"\u02BCn"],[496,"j\u030C"],[890," \u03B9"],[912,"\u03B9\u0308\u0301"],[944,"\u03C5\u0308\u0301"],[1415,"\u0565\u0582"],[7830,"h\u0331"],[7831,"t\u0308"],[7832,"w\u030A"],[7833,"y\u030A"],[7834,"a\u02BE"],[8016,"\u03C5\u0313"],[8018,"\u03C5\u0313\u0300"],[8020,"\u03C5\u0313\u0301"],[8022,"\u03C5\u0313\u0342"],[8064,"\u1F00\u03B9"],[8065,"\u1F01\u03B9"],[8066,"\u1F02\u03B9"],[8067,"\u1F03\u03B9"],[8068,"\u1F04\u03B9"],[8069,"\u1F05\u03B9"],[8070,"\u1F06\u03B9"],[8071,"\u1F07\u03B9"],[8072,"\u1F00\u03B9"],[8073,"\u1F01\u03B9"],[8074,"\u1F02\u03B9"],[8075,"\u1F03\u03B9"],[8076,"\u1F04\u03B9"],[8077,"\u1F05\u03B9"],[8078,"\u1F06\u03B9"],[8079,"\u1F07\u03B9"],[8080,"\u1F20\u03B9"],[8081,"\u1F21\u03B9"],[8082,"\u1F22\u03B9"],[8083,"\u1F23\u03B9"],[8084,"\u1F24\u03B9"],[8085,"\u1F25\u03B9"],[8086,"\u1F26\u03B9"],[8087,"\u1F27\u03B9"],[8088,"\u1F20\u03B9"],[8089,"\u1F21\u03B9"],[8090,"\u1F22\u03B9"],[8091,"\u1F23\u03B9"],[8092,"\u1F24\u03B9"],[8093,"\u1F25\u03B9"],[8094,"\u1F26\u03B9"],[8095,"\u1F27\u03B9"],[8096,"\u1F60\u03B9"],[8097,"\u1F61\u03B9"],[8098,"\u1F62\u03B9"],[8099,"\u1F63\u03B9"],[8100,"\u1F64\u03B9"],[8101,"\u1F65\u03B9"],[8102,"\u1F66\u03B9"],[8103,"\u1F67\u03B9"],[8104,"\u1F60\u03B9"],[8105,"\u1F61\u03B9"],[8106,"\u1F62\u03B9"],[8107,"\u1F63\u03B9"],[8108,"\u1F64\u03B9"],[8109,"\u1F65\u03B9"],[8110,"\u1F66\u03B9"],[8111,"\u1F67\u03B9"],[8114,"\u1F70\u03B9"],[8115,"\u03B1\u03B9"],[8116,"\u03AC\u03B9"],[8118,"\u03B1\u0342"],[8119,"\u03B1\u0342\u03B9"],[8124,"\u03B1\u03B9"],[8130,"\u1F74\u03B9"],[8131,"\u03B7\u03B9"],[8132,"\u03AE\u03B9"],[8134,"\u03B7\u0342"],[8135,"\u03B7\u0342\u03B9"],[8140,"\u03B7\u03B9"],[8146,"\u03B9\u0308\u0300"],[8147,"\u03B9\u0308\u0301"],[8150,"\u03B9\u0342"],[8151,"\u03B9\u0308\u0342"],[8162,"\u03C5\u0308\u0300"],[8163,"\u03C5\u0308\u0301"],[8164,"\u03C1\u0313"],[8166,"\u03C5\u0342"],[8167,"\u03C5\u0308\u0342"],[8178,"\u1F7C\u03B9"],[8179,"\u03C9\u03B9"],[8180,"\u03CE\u03B9"],[8182,"\u03C9\u0342"],[8183,"\u03C9\u0342\u03B9"],[8188,"\u03C9\u03B9"],[8360,"rs"],[8451,"\xB0c"],[8457,"\xB0f"],[8470,"no"],[8480,"sm"],[8481,"tel"],[8482,"tm"],[13169,"hpa"],[13171,"au"],[13173,"ov"],[13184,"pa"],[13185,"na"],[13186,"\u03BCa"],[13187,"ma"],[13188,"ka"],[13189,"kb"],[13190,"mb"],[13191,"gb"],[13194,"pf"],[13195,"nf"],[13196,"\u03BCf"],[13200,"hz"],[13201,"khz"],[13202,"mhz"],[13203,"ghz"],[13204,"thz"],[13225,"pa"],[13226,"kpa"],[13227,"mpa"],[13228,"gpa"],[13236,"pv"],[13237,"nv"],[13238,"\u03BCv"],[13239,"mv"],[13240,"kv"],[13241,"mv"],[13242,"pw"],[13243,"nw"],[13244,"\u03BCw"],[13245,"mw"],[13246,"kw"],[13247,"mw"],[13248,"k\u03C9"],[13249,"m\u03C9"],[13251,"bq"],[13254,"c\u2215kg"],[13255,"co."],[13256,"db"],[13257,"gy"],[13259,"hp"],[13261,"kk"],[13262,"km"],[13271,"ph"],[13273,"ppm"],[13274,"pr"],[13276,"sv"],[13277,"wb"],[64256,"ff"],[64257,"fi"],[64258,"fl"],[64259,"ffi"],[64260,"ffl"],[64261,"st"],[64262,"st"],[64275,"\u0574\u0576"],[64276,"\u0574\u0565"],[64277,"\u0574\u056B"],[64278,"\u057E\u0576"],[64279,"\u0574\u056D"]],pm=/[\u0221\u0234-\u024f\u02ae-\u02af\u02ef-\u02ff\u0350-\u035f\u0370-\u0373\u0376-\u0379\u037b-\u037d\u037f-\u0383\u038b\u038d\u03a2\u03cf\u03f7-\u03ff\u0487\u04cf\u04f6-\u04f7\u04fa-\u04ff\u0510-\u0530\u0557-\u0558\u0560\u0588\u058b-\u0590\u05a2\u05ba\u05c5-\u05cf\u05eb-\u05ef\u05f5-\u060b\u060d-\u061a\u061c-\u061e\u0620\u063b-\u063f\u0656-\u065f\u06ee-\u06ef\u06ff\u070e\u072d-\u072f\u074b-\u077f\u07b2-\u0900\u0904\u093a-\u093b\u094e-\u094f\u0955-\u0957\u0971-\u0980\u0984\u098d-\u098e\u0991-\u0992\u09a9\u09b1\u09b3-\u09b5\u09ba-\u09bb\u09bd\u09c5-\u09c6\u09c9-\u09ca\u09ce-\u09d6\u09d8-\u09db\u09de\u09e4-\u09e5\u09fb-\u0a01\u0a03-\u0a04\u0a0b-\u0a0e\u0a11-\u0a12\u0a29\u0a31\u0a34\u0a37\u0a3a-\u0a3b\u0a3d\u0a43-\u0a46\u0a49-\u0a4a\u0a4e-\u0a58\u0a5d\u0a5f-\u0a65\u0a75-\u0a80\u0a84\u0a8c\u0a8e\u0a92\u0aa9\u0ab1\u0ab4\u0aba-\u0abb\u0ac6\u0aca\u0ace-\u0acf\u0ad1-\u0adf\u0ae1-\u0ae5\u0af0-\u0b00\u0b04\u0b0d-\u0b0e\u0b11-\u0b12\u0b29\u0b31\u0b34-\u0b35\u0b3a-\u0b3b\u0b44-\u0b46\u0b49-\u0b4a\u0b4e-\u0b55\u0b58-\u0b5b\u0b5e\u0b62-\u0b65\u0b71-\u0b81\u0b84\u0b8b-\u0b8d\u0b91\u0b96-\u0b98\u0b9b\u0b9d\u0ba0-\u0ba2\u0ba5-\u0ba7\u0bab-\u0bad\u0bb6\u0bba-\u0bbd\u0bc3-\u0bc5\u0bc9\u0bce-\u0bd6\u0bd8-\u0be6\u0bf3-\u0c00\u0c04\u0c0d\u0c11\u0c29\u0c34\u0c3a-\u0c3d\u0c45\u0c49\u0c4e-\u0c54\u0c57-\u0c5f\u0c62-\u0c65\u0c70-\u0c81\u0c84\u0c8d\u0c91\u0ca9\u0cb4\u0cba-\u0cbd\u0cc5\u0cc9\u0cce-\u0cd4\u0cd7-\u0cdd\u0cdf\u0ce2-\u0ce5\u0cf0-\u0d01\u0d04\u0d0d\u0d11\u0d29\u0d3a-\u0d3d\u0d44-\u0d45\u0d49\u0d4e-\u0d56\u0d58-\u0d5f\u0d62-\u0d65\u0d70-\u0d81\u0d84\u0d97-\u0d99\u0db2\u0dbc\u0dbe-\u0dbf\u0dc7-\u0dc9\u0dcb-\u0dce\u0dd5\u0dd7\u0de0-\u0df1\u0df5-\u0e00\u0e3b-\u0e3e\u0e5c-\u0e80\u0e83\u0e85-\u0e86\u0e89\u0e8b-\u0e8c\u0e8e-\u0e93\u0e98\u0ea0\u0ea4\u0ea6\u0ea8-\u0ea9\u0eac\u0eba\u0ebe-\u0ebf\u0ec5\u0ec7\u0ece-\u0ecf\u0eda-\u0edb\u0ede-\u0eff\u0f48\u0f6b-\u0f70\u0f8c-\u0f8f\u0f98\u0fbd\u0fcd-\u0fce\u0fd0-\u0fff\u1022\u1028\u102b\u1033-\u1035\u103a-\u103f\u105a-\u109f\u10c6-\u10cf\u10f9-\u10fa\u10fc-\u10ff\u115a-\u115e\u11a3-\u11a7\u11fa-\u11ff\u1207\u1247\u1249\u124e-\u124f\u1257\u1259\u125e-\u125f\u1287\u1289\u128e-\u128f\u12af\u12b1\u12b6-\u12b7\u12bf\u12c1\u12c6-\u12c7\u12cf\u12d7\u12ef\u130f\u1311\u1316-\u1317\u131f\u1347\u135b-\u1360\u137d-\u139f\u13f5-\u1400\u1677-\u167f\u169d-\u169f\u16f1-\u16ff\u170d\u1715-\u171f\u1737-\u173f\u1754-\u175f\u176d\u1771\u1774-\u177f\u17dd-\u17df\u17ea-\u17ff\u180f\u181a-\u181f\u1878-\u187f\u18aa-\u1dff\u1e9c-\u1e9f\u1efa-\u1eff\u1f16-\u1f17\u1f1e-\u1f1f\u1f46-\u1f47\u1f4e-\u1f4f\u1f58\u1f5a\u1f5c\u1f5e\u1f7e-\u1f7f\u1fb5\u1fc5\u1fd4-\u1fd5\u1fdc\u1ff0-\u1ff1\u1ff5\u1fff\u2053-\u2056\u2058-\u205e\u2064-\u2069\u2072-\u2073\u208f-\u209f\u20b2-\u20cf\u20eb-\u20ff\u213b-\u213c\u214c-\u2152\u2184-\u218f\u23cf-\u23ff\u2427-\u243f\u244b-\u245f\u24ff\u2614-\u2615\u2618\u267e-\u267f\u268a-\u2700\u2705\u270a-\u270b\u2728\u274c\u274e\u2753-\u2755\u2757\u275f-\u2760\u2795-\u2797\u27b0\u27bf-\u27cf\u27ec-\u27ef\u2b00-\u2e7f\u2e9a\u2ef4-\u2eff\u2fd6-\u2fef\u2ffc-\u2fff\u3040\u3097-\u3098\u3100-\u3104\u312d-\u3130\u318f\u31b8-\u31ef\u321d-\u321f\u3244-\u3250\u327c-\u327e\u32cc-\u32cf\u32ff\u3377-\u337a\u33de-\u33df\u33ff\u4db6-\u4dff\u9fa6-\u9fff\ua48d-\ua48f\ua4c7-\uabff\ud7a4-\uf8ff\ufa2e-\ufa2f\ufa6b-\ufaff\ufb07-\ufb12\ufb18-\ufb1c\ufb37\ufb3d\ufb3f\ufb42\ufb45\ufbb2-\ufbd2\ufd40-\ufd4f\ufd90-\ufd91\ufdc8-\ufdef\ufdfd-\ufdff\ufe10-\ufe1f\ufe24-\ufe2f\ufe47-\ufe48\ufe53\ufe67\ufe6c-\ufe6f\ufe75\ufefd-\ufefe\uff00\uffbf-\uffc1\uffc8-\uffc9\uffd0-\uffd1\uffd8-\uffd9\uffdd-\uffdf\uffe7\uffef-\ufff8\ufffd-\u{102ff}\u{1031f}\u{10324}-\u{1032f}\u{1034b}-\u{103ff}\u{10426}-\u{10427}\u{1044e}-\u{1cfff}\u{1d0f6}-\u{1d0ff}\u{1d127}-\u{1d129}\u{1d1de}-\u{1d3ff}\u{1d455}\u{1d49d}\u{1d4a0}-\u{1d4a1}\u{1d4a3}-\u{1d4a4}\u{1d4a7}-\u{1d4a8}\u{1d4ad}\u{1d4ba}\u{1d4bc}\u{1d4c1}\u{1d4c4}\u{1d506}\u{1d50b}-\u{1d50c}\u{1d515}\u{1d51d}\u{1d53a}\u{1d53f}\u{1d545}\u{1d547}-\u{1d549}\u{1d551}\u{1d6a4}-\u{1d6a7}\u{1d7ca}-\u{1d7cd}\u{1d800}-\u{1ffff}\u{2a6d7}-\u{2f7ff}\u{2fa1e}-\u{e0000}\u{e0002}-\u{e001f}\u{e0080}-\u{10ffff}]/u,mm=/ +(?![\u0300-\u034f\u0360-\u036f\u0483-\u0486\u0488-\u0489\u0591-\u05a1\u05a3-\u05b9\u05bb-\u05bc\u05bf\u05c1-\u05c2\u05c4\u064b-\u0655\u0670\u06d6-\u06dc\u06de-\u06e4\u06e7-\u06e8\u06ea-\u06ed\u0711\u0730-\u074a\u07a6-\u07b0\u0901-\u0903\u093c\u093e-\u094f\u0951-\u0954\u0962-\u0963\u0981-\u0983\u09bc\u09be-\u09c4\u09c7-\u09c8\u09cb-\u09cd\u09d7\u09e2-\u09e3\u0a02\u0a3c\u0a3e-\u0a42\u0a47-\u0a48\u0a4b-\u0a4d\u0a70-\u0a71\u0a81-\u0a83\u0abc\u0abe-\u0ac5\u0ac7-\u0ac9\u0acb-\u0acd\u0b01-\u0b03\u0b3c\u0b3e-\u0b43\u0b47-\u0b48\u0b4b-\u0b4d\u0b56-\u0b57\u0b82\u0bbe-\u0bc2\u0bc6-\u0bc8\u0bca-\u0bcd\u0bd7\u0c01-\u0c03\u0c3e-\u0c44\u0c46-\u0c48\u0c4a-\u0c4d\u0c55-\u0c56\u0c82-\u0c83\u0cbe-\u0cc4\u0cc6-\u0cc8\u0cca-\u0ccd\u0cd5-\u0cd6\u0d02-\u0d03\u0d3e-\u0d43\u0d46-\u0d48\u0d4a-\u0d4d\u0d57\u0d82-\u0d83\u0dca\u0dcf-\u0dd4\u0dd6\u0dd8-\u0ddf\u0df2-\u0df3\u0e31\u0e34-\u0e3a\u0e47-\u0e4e\u0eb1\u0eb4-\u0eb9\u0ebb-\u0ebc\u0ec8-\u0ecd\u0f18-\u0f19\u0f35\u0f37\u0f39\u0f3e-\u0f3f\u0f71-\u0f84\u0f86-\u0f87\u0f90-\u0f97\u0f99-\u0fbc\u0fc6\u102c-\u1032\u1036-\u1039\u1056-\u1059\u1712-\u1714\u1732-\u1734\u1752-\u1753\u1772-\u1773\u17b4-\u17d3\u180b-\u180d\u18a9\u20d0-\u20ea\u302a-\u302f\u3099-\u309a\ufb1e\ufe00-\ufe0f\ufe20-\ufe23\u{1d165}-\u{1d169}\u{1d16d}-\u{1d172}\u{1d17b}-\u{1d182}\u{1d185}-\u{1d18b}\u{1d1aa}-\u{1d1ad}])/gu,gm="0.9.2342.19200300.100.1.25",ym="1.2.840.113549.1.9.1",vm=new Set(["2.5.4.3","2.5.4.4","2.5.4.5","2.5.4.6","2.5.4.7","2.5.4.8","2.5.4.9","2.5.4.10","2.5.4.11","2.5.4.12","2.5.4.15","2.5.4.17","2.5.4.41","2.5.4.42","2.5.4.43","2.5.4.44","2.5.4.46","2.5.4.65","2.5.4.97","0.9.2342.19200300.100.1.1"]),bm=/[\t-\r\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/g,Am=/[\0-\u0008\u000e-\u001f\u007f-\u0084\u0086-\u009f\u00ad\u034f\u06dd\u070f\u1806\u180b-\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2063\u206a-\u206f\ufe00-\ufe0f\ufeff\ufff9-\ufffc\u{1d173}-\u{1d17a}\u{e0001}\u{e0020}-\u{e007f}]/gu,Sm=new Map([["\u{2F868}","\u{2136A}"],["\u{2F874}","\u5F33"],["\u{2F91F}","\u43AB"],["\u{2F95F}","\u7AAE"],["\u{2F9BF}","\u4D57"]]),$s;function wm(e){if(!$s){$s=new Map(hm.map(([r,i])=>[String.fromCodePoint(r),i]));for(let[r,i,n,s]of dm)for(let o=r;o<=i;o+=n)$s.set(String.fromCodePoint(o),String.fromCodePoint(o+s))}let t="";for(let r of e)t+=$s.get(r)??r;return t}function _m(e){let t=e.replace(bm," ").replace(Am,"");if(!pm.test(t))return wm(t).replace(/[\u{2f868}\u{2f874}\u{2f91f}\u{2f95f}\u{2f9bf}]/gu,r=>Sm.get(r)).normalize("NFKC").replace(mm,(r,i,n)=>i===0||i+r.length===n.length?"":" ")}function Em({type:e,value:t}){if(t.anyValue)return JSON.stringify([e,"any",O.encode(t.anyValue)]);let r=t.toString();if(e===gm||e===ym)return JSON.stringify([e,"ascii",r.replace(/[A-Z]+/g,i=>i.toLowerCase())]);if(vm.has(e)){let i=_m(r);if(i!==void 0)return JSON.stringify([e,"prepared",i])}return JSON.stringify([e,"string",r])}function Cm(e){return JSON.stringify(Array.from(e,t=>Array.from(t,Em).sort()))}var Im=/^[0-2](?:\.(?:0|[1-9][0-9]*))+$/;function xm(e){return new RegExp(Im).test(e)}var Pf=class{constructor(e={}){this.items=new Map;for(let t in e)this.register(t,e[t])}get(e){return this.items.get(e.toLowerCase())??null}findId(e){return xm(e)?e:this.get(e)}register(e,t){this.items.set(e.toLowerCase(),t),this.items.set(t.toLowerCase(),e)}},he=new Pf;he.register("CN","2.5.4.3");he.register("L","2.5.4.7");he.register("ST","2.5.4.8");he.register("O","2.5.4.10");he.register("OU","2.5.4.11");he.register("C","2.5.4.6");he.register("STREET","2.5.4.9");he.register("DC","0.9.2342.19200300.100.1.25");he.register("UID","0.9.2342.19200300.100.1.1");he.register("E","1.2.840.113549.1.9.1");he.register("G","2.5.4.42");he.register("I","2.5.4.43");he.register("SN","2.5.4.4");he.register("T","2.5.4.12");function Bm(e,t){return`\\${O.encode(Lr.encode(t)).toUpperCase()}`}function km(e){return e.replace(/([,+"\\<>;])/g,"\\$1").replace(/^([ #])/,"\\$1").replace(/([ ]$)/,"\\$1").replace(/([\r\n\t])/,Bm)}var Ir=class Tf{static isASCII(t){for(let r=0;r<t.length;r++)if(t.charCodeAt(r)>255)return!1;return!0}static isPrintableString(t){return/^[A-Za-z0-9 '()+,-./:=?]*$/g.test(t)}#e;constructor(t,r={}){this.extraNames=new Pf,this.asn=new G;for(let i in r)if(Object.prototype.hasOwnProperty.call(r,i)){let n=r[i];this.extraNames.register(i,n)}typeof t=="string"?this.asn=this.fromString(t):t instanceof G?this.asn=t:P(t)?this.asn=A.parse(t,G):this.asn=this.fromJSON(t)}getField(t){let r=this.extraNames.findId(t)||he.findId(t),i=[];for(let n of this.asn)for(let s of n)s.type===r&&i.push(s.value.toString());return i}getName(t){return this.extraNames.get(t)||he.get(t)}toString(){return this.asn.map(t=>t.map(r=>`${this.getName(r.type)||r.type}=${r.value.anyValue?`#${O.encode(r.value.anyValue)}`:km(r.value.toString())}`).join("+")).join(", ")}toJSON(){let t=[];for(let r of this.asn){let i={};for(let n of r){let s=this.getName(n.type)||n.type;i[s]??=[],i[s].push(n.value.anyValue?`#${O.encode(n.value.anyValue)}`:n.value.toString())}t.push(i)}return t}fromString(t){let r=new G,i=/(\d\.[\d.]*\d|[A-Za-z]+)=((?:"")|(?:".*?[^\\]")|(?:[^,+"\\](?=[,+]|$))|(?:[^,+].*?(?:[^\\][,+]))|(?:))([,+])?/g,n=null,s=",";for(;n=i.exec(`${t},`);){let[,o,a]=n,c=a[a.length-1];(c===","||c==="+")&&(a=a.slice(0,a.length-1),n[3]=c);let l=n[3];o=this.getTypeOid(o);let f=this.createAttribute(o,a);s==="+"?r[r.length-1].push(f):r.push(new ft([f])),s=l}return r}fromJSON(t){let r=new G;for(let i of t){let n=new ft;for(let s in i){let o=this.getTypeOid(s),a=i[s];for(let c of a){let l=this.createAttribute(o,c);n.push(l)}}r.push(n)}return r}getTypeOid(t){if(/[\d.]+/.test(t)||(t=this.getName(t)||""),!t)throw new Error(`Cannot get OID for name type '${t}'`);return t}createAttribute(t,r){let i=new Gr({type:t});if(typeof r=="object")for(let n in r)switch(n){case"ia5String":i.value.ia5String=r[n];break;case"utf8String":i.value.utf8String=r[n];break;case"universalString":i.value.universalString=r[n];break;case"bmpString":i.value.bmpString=r[n];break;case"printableString":i.value.printableString=r[n]}else if(r[0]==="#")i.value.anyValue=R(O.decode(r.slice(1),Fe));else{let n=this.processStringValue(r);t===this.getName("E")||t===this.getName("DC")?i.value.ia5String=n:Tf.isPrintableString(n)?i.value.printableString=n:i.value.utf8String=n}return i}processStringValue(t){let r=/"(.*?[^\\])?"/.exec(t);return r&&(t=r[1]),t.replace(/\\0a/gi,`
`).replace(/\\0d/gi,"\r").replace(/\\0g/gi,"	").replace(/\\(.)/g,"$1")}toArrayBuffer(){return A.serialize(this.asn)}get matchingKey(){return this.#e??=Cm(this.asn),this.#e}async getThumbprint(t,r){let i,n="SHA-1";return t&&(typeof t=="object"&&"subtle"in t?i=t:(n=t,i=r)),i??=we.get(),await i.subtle.digest(n,this.toArrayBuffer())}},Df="Cannot initialize GeneralName from ASN.1 data.",wf=`${Df} Unsupported string format in use.`,Nm=`${Df} Value doesn't match to GUID regular expression.`,_f=/^([0-9a-f]{8})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{12})$/i,Ef="1.3.6.1.4.1.311.25.1",Cf="1.3.6.1.4.1.311.20.2.3";var Ga="email";var qa="guid";var zt=class extends Hn{constructor(...e){let t,r;if(P(e[0]))r=e[1],t=A.parse(e[0],T,r);else if(typeof e[0]=="string")switch(r=ze,e[0]){case"dn":{let i=new Ir(e[1]).toArrayBuffer(),n=A.parse(i,G,ze);t=new T({directoryName:n});break}case"dns":t=new T({dNSName:e[1]});break;case Ga:t=new T({rfc822Name:e[1]});break;case qa:{let i=new RegExp(_f,"i").exec(e[1]);if(!i)throw new Error("Cannot parse GUID value. Value doesn't match to regular expression");let n=i.slice(1).map((s,o)=>o<3?O.encode(new Uint8Array(O.decode(s,Fe)).reverse()):s).join("");t=new T({otherName:new ar({typeId:Ef,value:A.serialize(new K(O.decode(n,Fe)))})});break}case"ip":t=new T({iPAddress:e[1]});break;case"id":t=new T({registeredID:e[1]});break;case"upn":t=new T({otherName:new ar({typeId:Cf,value:A.serialize(As.toASN(e[1]))})});break;case"url":t=new T({uniformResourceIdentifier:e[1]});break;default:throw new Error("Cannot create GeneralName. Unsupported type of the name")}else t=e[0],r=e[1]??ze;super(t,r)}onInit(e){if(e.dNSName!=null)this.type="dns",this.value=e.dNSName;else if(e.rfc822Name!=null)this.type=Ga,this.value=e.rfc822Name;else if(e.iPAddress!=null)this.type="ip",this.value=e.iPAddress;else if(e.uniformResourceIdentifier!=null)this.type="url",this.value=e.uniformResourceIdentifier;else if(e.registeredID!=null)this.type="id",this.value=e.registeredID;else if(e.directoryName!=null)this.type="dn",this.value=new Ir(e.directoryName).toString();else if(e.otherName!=null)if(e.otherName.typeId===Ef){this.type=qa;let t=A.parse(e.otherName.value,K,this.parseOptions),r=new RegExp(_f,"i").exec(O.encode(t));if(!r)throw new Error(Nm);this.value=r.slice(1).map((i,n)=>n<3?O.encode(new Uint8Array(O.decode(i,Fe)).reverse()):i).join("-")}else if(e.otherName.typeId===Cf)this.type="upn",this.value=A.parse(e.otherName.value,re,this.parseOptions).toString();else throw new Error(wf);else throw new Error(wf)}toJSON(){return{type:this.type,value:this.value}}toTextObject(){let e;switch(this.type){case"dn":case"dns":case qa:case"ip":case"id":case"upn":case"url":e=this.type.toUpperCase();break;case Ga:e="Email";break;default:throw new Error("Unsupported GeneralName type")}let t=this.value;return this.type==="id"&&(t=Jt.toString(t)),new V(e,void 0,t)}},Ti=class extends Hn{static{this.NAME="GeneralNames"}constructor(e,t){let r,i=ze;if(e instanceof ce)r=e;else if(Array.isArray(e)){let n=[];for(let s of e)if(s instanceof T)n.push(s);else{let o=A.parse(new zt(s.type,s.value).rawData,T,ze);n.push(o)}r=new ce(n)}else if(P(e))r=A.parse(e,ce,t),i=t??{};else throw new Error("Cannot initialize GeneralNames. Incorrect incoming arguments");super(r,i)}onInit(e){let t=[];for(let r of e){let i=null;try{i=new zt(r,this.parseOptions)}catch{continue}t.push(i)}this.items=t}toJSON(){return this.items.map(e=>e.toJSON())}toTextObject(){let e=super.toTextObjectEmpty();for(let t of this.items){let r=t.toTextObject(),i=e[r[V.NAME]];Array.isArray(i)||(i=[],e[r[V.NAME]]=i),i.push(r)}return e}},Vn="-----",qt=`${Vn}BEGIN `,Ft=`${Vn}END `;function jf(e,t,r=0){if(!e.endsWith(Vn)||!t.startsWith(Ft))return;let i=e.length-5,n=e.indexOf(qt,r);if(n<0||n+qt.length>=i)return;let s=e.slice(n+qt.length,i);if(t.startsWith(s+Vn,Ft.length))return{type:s,offset:n};if(e.indexOf(qt,n+qt.length)<0)return;let o=Math.min(s.length-1,t.length-Ft.length-5);if(o<=0)return;let a=t.slice(Ft.length,Ft.length+o),c=new Uint32Array(a.length);for(let f=1,g=0;f<a.length;f++){for(;g&&a[f]!==a[g];)g=c[g-1];a[f]===a[g]&&g++,c[f]=g}let l=0;for(let f=n+qt.length;f<i;f++){for(;l&&(l===a.length||e[f]!==a[l]);)l=c[l-1];e[f]===a[l]&&l++}for(;l;){let f=i-l-qt.length;if(f>=r&&e.startsWith(qt,f)&&t.startsWith(Vn,Ft.length+l))return{type:e.slice(i-l,i),offset:f};l=c[l-1]}}function Om(e){let t=e.indexOf(":");return t>0&&t+2<e.length&&e[t+1]===" "}function If(e,t=!1){let r=[],i,n,s;for(let o=e.length-1;o>=0;o--){let a=e[o];if(s){let c=jf(a,e[s.end]);if(c&&(r.push({...c,begin:o,body:s}),t))return r}if(a.length&&!/[^a-zA-Z0-9=+/]/.test(a)){let c=i?.end??(e[o+1]?.startsWith(Ft)?o+1:void 0);i=c===void 0?void 0:{start:o,end:c},s=n=i}else a.length?Om(a)?s=n:a.length>1&&a[0]===" "?s=void 0:s=n=void 0:s=n=i,i=void 0}return r.reverse()}var yt=class{static{this.CertificateTag="CERTIFICATE"}static{this.CrlTag="CRL"}static{this.CertificateRequestTag="CERTIFICATE REQUEST"}static{this.PublicKeyTag="PUBLIC KEY"}static{this.PrivateKeyTag="PRIVATE KEY"}static isPem(e){return typeof e=="string"&&If(e.replace(/\r/g,"").split(`
`),!0).length>0}static decodeWithHeaders(e){let t=e.replace(/\r/g,"").split(`
`),r=[],i=-1,n=0;for(let s of If(t)){let f=function(){c&&(c.value=l.join(""),a.headers.push(c),l.length=0)};if(s.begin<i)continue;let o=s.begin===i&&s.offset<n?jf(t[s.begin],t[s.body.end],n):s;if(!o)continue;let a={type:o.type,headers:[],rawData:R(Me.decode(t.slice(s.body.start,s.body.end).join("")))},c=null,l=[];for(let g=s.begin+1;g<s.body.start;g++){let I=t[g];if(!I)continue;let[W,Zt]=I.split(/:(.*)/);if(Zt===void 0){if(!c)throw new Error("Cannot parse PEM string. Incorrect header value");l.push(W.trim())}else f(),c={key:W,value:""},l.push(Zt.trim())}f(),r.push(a),i=s.body.end,n=Ft.length+o.type.length+5}return r}static decode(e){return this.decodeWithHeaders(e).map(t=>t.rawData)}static decodeFirst(e){let t=this.decode(e);if(!t.length)throw new RangeError("PEM string doesn't contain any objects");return t[0]}static encode(e,t){if(Array.isArray(e)){let r=new Array;return t?e.forEach(i=>{if(!P(i))throw new TypeError("Cannot encode array of BufferSource in PEM format. Not all items of the array are BufferSource");r.push(this.encodeStruct({type:t,rawData:R(i)}))}):e.forEach(i=>{if(!("type"in i))throw new TypeError("Cannot encode array of PemStruct in PEM format. Not all items of the array are PemStrut");r.push(this.encodeStruct(i))}),r.join(`
`)}else{if(!t)throw new Error("Required argument 'tag' is missed");return this.encodeStruct({type:t,rawData:R(e)})}}static encodeStruct(e){let t=e.type.toLocaleUpperCase(),r=[];if(r.push(`-----BEGIN ${t}-----`),e.headers?.length){for(let n of e.headers)r.push(`${n.key}: ${n.value}`);r.push("")}let i=Me.encode(e.rawData);for(let n=0;n<i.length;n+=64)r.push(i.substring(n,n+64));return r.push(`-----END ${t}-----`),r.join(`
`)}},Xt=class Xa extends Hn{static isAsnEncoded(t){return P(t)||typeof t=="string"}static toArrayBuffer(t){if(typeof t=="string"){if(yt.isPem(t))return yt.decode(t)[0];if(O.is(t,Fe))return R(O.decode(t,Fe));if(Me.is(t))return R(Me.decode(t));if(ct.is(t))return R(ct.decode(t));throw new TypeError("Unsupported format of 'raw' argument. Must be one of DER, PEM, HEX, Base64, or Base4Url")}else{let r=_(t);if(r.length>0&&r[0]===48)return R(t);let i=Dr.encode(t);if(yt.isPem(i))return yt.decode(i)[0];if(O.is(i,Fe))return R(O.decode(i,Fe));if(Me.is(i))return R(Me.decode(i));if(ct.is(i))return R(ct.decode(i));throw new TypeError("Unsupported format of 'raw' argument. Must be one of DER, PEM, HEX, Base64, or Base4Url")}}constructor(...t){Xa.isAsnEncoded(t[0])?super(Xa.toArrayBuffer(t[0]),t[1],t[2]):super(t[0],t[1])}toString(t="pem"){return t==="pem"?yt.encode(this.rawData,this.tag):super.toString(t)}},Oi=class qs extends Xt{static async create(t,r=we.get()){if(t instanceof qs)return t;if(kf.isCryptoKey(t)){if(t.type!=="public")throw new TypeError("Public key is required");let i=await r.subtle.exportKey("spki",t);return new qs(i)}else{if(t.publicKey)return t.publicKey;if(P(t))return new qs(t);throw new TypeError("Unsupported PublicKeyType")}}constructor(t,r){Xt.isAsnEncoded(t)?super(t,ge,r):super(t,r),this.tag=yt.PublicKeyTag}async export(t,r,i){let n,s=["verify"],o={hash:"SHA-256",...this.algorithm};r?(o=t,s=r,n=i):n=t,n??=we.get();let a=this.rawData,c=A.parse(this.rawData,ge,this.parseOptions);return c.algorithm.algorithm===mt&&(a=Rm(c,a)),n.subtle.importKey("spki",a,o,!0,s)}onInit(t){let r=q.resolve(Ri),i=this.algorithm=r.toWebAlgorithm(t.algorithm);if(t.algorithm.algorithm===Ke){let n=A.parse(t.subjectPublicKey,_n,this.parseOptions),s=_(n.modulus);i.publicExponent=_(n.publicExponent),i.modulusLength=(s[0]?s:s.slice(1)).byteLength<<3}}async getThumbprint(t,r){let i,n="SHA-1";return t&&(typeof t=="object"&&"subtle"in t?i=t:(n=t,i=r)),i??=we.get(),await i.subtle.digest(n,this.rawData)}async getKeyIdentifier(t,r){let i,n="SHA-1";t&&(typeof t=="object"&&"subtle"in t?i=t:(n=t,i=r)),i??=we.get();let s=A.parse(this.rawData,ge,this.parseOptions);return await i.subtle.digest(n,s.subjectPublicKey)}toTextObject(){let t=this.toTextObjectEmpty(),r=A.parse(this.rawData,ge,this.parseOptions);switch(t.Algorithm=Pi.serializeAlgorithm(r.algorithm),r.algorithm.algorithm){case Vt:t["EC Point"]=r.subjectPublicKey;break;case Ke:default:t["Raw Data"]=r.subjectPublicKey}return t}};function Rm(e,t){return e.algorithm=new w({algorithm:Ke,parameters:null}),t=A.serialize(e),t}var Pm=class Ja extends Xe{static{this.NAME="Authority Key Identifier"}static async create(t,r=!1,i=we.get()){if("name"in t&&"serialNumber"in t)return new Ja(t,r);let n=await(await Oi.create(t,i)).getKeyIdentifier(i);return new Ja(O.encode(n),r)}constructor(...t){if(P(t[0]))super(t[0],t[1]);else if(typeof t[0]=="string"){let r=new dt({keyIdentifier:new zr(O.decode(t[0],Fe))});super(ur,t[1],A.serialize(r))}else{let r=t[0],i=r.name instanceof Ti?A.parse(r.name.rawData,ce,ze):r.name,n=new dt({authorityCertIssuer:i,authorityCertSerialNumber:R(O.decode(r.serialNumber,Fe))});super(ur,t[1],A.serialize(n))}}onInit(t){super.onInit(t);let r=A.parse(t.extnValue,dt,this.parseOptions);r.keyIdentifier&&(this.keyId=O.encode(r.keyIdentifier)),(r.authorityCertIssuer||r.authorityCertSerialNumber)&&(this.certId={name:r.authorityCertIssuer||[],serialNumber:r.authorityCertSerialNumber?O.encode(r.authorityCertSerialNumber):""})}toTextObject(){let t=this.toTextObjectWithoutValue(),r=A.parse(this.value,dt,this.parseOptions);return r.authorityCertIssuer&&(t["Authority Issuer"]=new Ti(r.authorityCertIssuer).toTextObject()),r.authorityCertSerialNumber&&(t["Authority Serial Number"]=r.authorityCertSerialNumber),r.keyIdentifier&&(t[""]=r.keyIdentifier),t}},ic=class extends Xe{static{this.NAME="Basic Constraints"}constructor(...e){if(P(e[0])){super(e[0],e[1]);let t=A.parse(this.value,Xr,this.parseOptions);this.ca=t.cA,this.pathLength=t.pathLenConstraint}else{let t=new Xr({cA:e[0],pathLenConstraint:e[1]});super(tn,e[2],A.serialize(t)),this.ca=e[0],this.pathLength=e[1]}}toTextObject(){let e=this.toTextObjectWithoutValue();return this.ca&&(e.CA=this.ca),this.pathLength!==void 0&&(e["Path Length"]=this.pathLength),e}};var Tm=class extends Xe{static{this.NAME="Extended Key Usages"}constructor(...e){if(P(e[0])){super(e[0],e[1]);let t=A.parse(this.value,Yr,this.parseOptions);this.usages=t.map(r=>r)}else{let t=new Yr(e[0]);super(an,e[1],A.serialize(t)),this.usages=e[0]}}toTextObject(){let e=this.toTextObjectWithoutValue();return e[""]=this.usages.map(t=>Jt.toString(t)).join(", "),e}};var Dm=class extends Xe{static{this.NAME="Key Usages"}constructor(...e){if(P(e[0])){super(e[0],e[1]);let t=A.parse(this.value,un,this.parseOptions);this.usages=t.toNumber()}else{let t=new un(e[0]);super(cn,e[1],A.serialize(t)),this.usages=e[0]}}toTextObject(){let e=this.toTextObjectWithoutValue();return e[""]=A.parse(this.value,un,this.parseOptions).toJSON().join(", "),e}},jm=class Lf extends Xe{static{this.NAME="Subject Key Identifier"}static async create(t,r=!1,i=we.get()){let n=await(await Oi.create(t,i)).getKeyIdentifier(i);return new Lf(O.encode(n),r)}constructor(...t){if(P(t[0])){super(t[0],t[1]);let r=A.parse(this.value,dr,this.parseOptions);this.keyId=O.encode(r)}else{let r=typeof t[0]=="string"?O.decode(t[0],Fe):t[0],i=new dr(r);super(Qr,t[1],A.serialize(i)),this.keyId=O.encode(r)}}toTextObject(){let t=this.toTextObjectWithoutValue();return t[""]=A.parse(this.value,dr,this.parseOptions),t}},nc=class extends Xe{static{this.NAME="Subject Alternative Name"}constructor(...e){P(e[0])?super(e[0],e[1]):super(fn,e[1],new Ti(e[0]||[]).rawData)}onInit(e){super.onInit(e);let t=A.parse(e.extnValue,ln,this.parseOptions);this.names=new Ti(t)}toTextObject(){let e=this.toTextObjectWithoutValue(),t=this.names.toTextObject();for(let r in t)e[r]=t[r];return e}},De=class{static{this.items=new Map}static register(e,t){this.items.set(e,t)}static create(e,t){let r=new Xe(e,t),i=this.items.get(r.type);return i?new i(e,t):r}},Lm=class extends Xe{static{this.NAME="Certificate Policies"}constructor(...e){if(P(e[0])){super(e[0],e[1]);let t=A.parse(this.value,Jr,this.parseOptions);this.policies=t.map(r=>r.policyIdentifier)}else{let t=e[0],r=e[1]??!1,i=new Jr(t.map(n=>new Zr({policyIdentifier:n})));super(sn,r,A.serialize(i)),this.policies=t}}toTextObject(){let e=this.toTextObjectWithoutValue();return e.Policy=this.policies.map(t=>new V("",{},Jt.toString(t))),e}};De.register(sn,Lm);var Vm=class extends Xe{static{this.NAME="CRL Distribution Points"}constructor(...e){if(P(e[0]))super(e[0],e[1]);else if(Array.isArray(e[0])&&typeof e[0][0]=="string"){let t=e[0].map(i=>new fr({distributionPoint:new Pt({fullName:[new T({uniformResourceIdentifier:i})]})})),r=new lr(t);super(on,e[1],A.serialize(r))}else{let t=new lr(e[0]);super(on,e[1],A.serialize(t))}this.distributionPoints??=[]}onInit(e){super.onInit(e);let t=A.parse(e.extnValue,lr,this.parseOptions);this.distributionPoints=t}toTextObject(){let e=this.toTextObjectWithoutValue();return e["Distribution Point"]=this.distributionPoints.map(t=>{let r=new V("");return t.distributionPoint?.fullName&&(r[""]=t.distributionPoint.fullName.map(i=>new zt(i).toString()).join(", ")),t.reasons&&(r.Reasons=t.reasons.toString()),t.cRLIssuer&&(r["CRL Issuer"]=t.cRLIssuer.map(i=>i.toString()).join(", ")),r}),e}},Mm=class extends Xe{static{this.NAME="Authority Info Access"}constructor(...e){if(P(e[0]))super(e[0],e[1]);else if(e[0]instanceof Ot){let t=new Ot(e[0]);super(en,e[1],A.serialize(t))}else{let t=e[0],r=new Ot;Ks(r,t,_s,"ocsp"),Ks(r,t,Es,"caIssuers"),Ks(r,t,Cs,"timeStamping"),Ks(r,t,Is,"caRepository"),super(en,e[1],A.serialize(r))}this.ocsp??=[],this.caIssuers??=[],this.timeStamping??=[],this.caRepository??=[]}onInit(e){super.onInit(e),this.ocsp=[],this.caIssuers=[],this.timeStamping=[],this.caRepository=[],A.parse(e.extnValue,Ot,this.parseOptions).forEach(t=>{switch(t.accessMethod){case _s:this.ocsp.push(new zt(t.accessLocation));break;case Es:this.caIssuers.push(new zt(t.accessLocation));break;case Cs:this.timeStamping.push(new zt(t.accessLocation));break;case Is:this.caRepository.push(new zt(t.accessLocation))}})}toTextObject(){let e=this.toTextObjectWithoutValue();return this.ocsp.length&&Ws(e,"OCSP",this.ocsp),this.caIssuers.length&&Ws(e,"CA Issuers",this.caIssuers),this.timeStamping.length&&Ws(e,"Time Stamping",this.timeStamping),this.caRepository.length&&Ws(e,"CA Repository",this.caRepository),e}};function Ws(e,t,r){if(r.length===1)e[t]=r[0].toTextObject();else{let i=new V("");r.forEach((n,s)=>{let o=n.toTextObject(),a=`${o[V.NAME]} ${s+1}`,c=i[a];Array.isArray(c)||(c=[],i[a]=c),c.push(o)}),e[t]=i}}function Ks(e,t,r,i){let n=t[i];n&&(Array.isArray(n)?n:[n]).forEach(s=>{typeof s=="string"&&(s=new zt("url",s)),e.push(new Fr({accessMethod:r,accessLocation:A.parse(s.rawData,T,ze)}))})}var Hm=class extends Xe{static{this.NAME="Issuer Alternative Name"}constructor(...e){P(e[0])?super(e[0],e[1]):super(Ns,e[1],new Ti(e[0]||[]).rawData)}onInit(e){super.onInit(e);let t=A.parse(e.extnValue,ce,this.parseOptions);this.names=new Ti(t)}toTextObject(){let e=this.toTextObjectWithoutValue(),t=this.names.toTextObject();for(let r in t)e[r]=t[r];return e}},sc=class Vf extends Hn{static{this.NAME="Attribute"}constructor(...t){let r,i;if(P(t[0]))r=R(t[0]),i=t[1];else{let n=t[0],s=Array.isArray(t[1])?t[1].map(o=>R(o)):[];r=A.serialize(new Qe({type:n,values:s})),i=ze}super(r,Qe,i)}onInit(t){this.type=t.type,this.values=t.values}toTextObject(){let t=this.toTextObjectWithoutValue();return t.Value=this.values.map(r=>new V("",{"":r})),t}toTextObjectWithoutValue(){let t=this.toTextObjectEmpty();return t[V.NAME]===Vf.NAME&&(t[V.NAME]=Jt.toString(this.type)),t}},Um=class extends sc{static{this.NAME="Challenge Password"}constructor(...e){if(P(e[0]))super(e[0],e[1]);else{let t=new Rn({printableString:e[0]});super(Ka,[A.serialize(t)])}this.password??=""}onInit(e){if(super.onInit(e),this.values[0]){let t=A.parse(this.values[0],Rn,this.parseOptions);this.password=t.toString()}}toTextObject(){let e=this.toTextObjectWithoutValue();return e[V.VALUE]=this.password,e}},Mf=class extends sc{static{this.NAME="Extensions"}constructor(...e){if(P(e[0]))super(e[0],e[1]);else{let t=e[0],r=new Ie;for(let i of t)r.push(A.parse(i.rawData,Ae,ze));super(Tn,[A.serialize(r)])}this.items??=[]}onInit(e){if(super.onInit(e),this.values[0]){let t=A.parse(this.values[0],Ie,this.parseOptions);this.items=t.map(r=>De.create(A.serialize(r),this.parseOptions))}}toTextObject(){let e=this.toTextObjectWithoutValue(),t=this.items.map(r=>r.toTextObject());for(let r of t)e[r[V.NAME]]=r;return e}},oc=class{static{this.items=new Map}static register(e,t){this.items.set(e,t)}static create(e,t){let r=new sc(e,t),i=this.items.get(r.type);return i?new i(e,t):r}},Js="crypto.signatureFormatter",$m=class{toAsnSignature(e,t){return R(t)}toWebSignature(e,t){return R(t)}},Fs,Za=Fs=class{static createPssParams(t,r){let i=Fs.getHashAlgorithm(t);return i?new gt({hashAlgorithm:i,maskGenAlgorithm:new w({algorithm:wr,parameters:A.serialize(i)}),saltLength:r}):null}static getHashAlgorithm(t){let r=q.resolve(Ri);return typeof t=="string"?r.toAsnAlgorithm({name:t}):typeof t=="object"&&t&&"name"in t?r.toAsnAlgorithm(t):null}toAsnAlgorithm(t){switch(t.name.toLowerCase()){case"rsassa-pkcs1-v1_5":if("hash"in t){let r;if(typeof t.hash=="string")r=t.hash;else if(t.hash&&typeof t.hash=="object"&&"name"in t.hash&&typeof t.hash.name=="string")r=t.hash.name.toUpperCase();else throw new Error("Cannot get hash algorithm name");switch(r.toLowerCase()){case"sha-1":return new w({algorithm:vr,parameters:null});case"sha-256":return new w({algorithm:br,parameters:null});case"sha-384":return new w({algorithm:Ar,parameters:null});case"sha-512":return new w({algorithm:Sr,parameters:null})}}else return new w({algorithm:Ke,parameters:null});break;case"rsa-pss":if("hash"in t){if(!("saltLength"in t&&typeof t.saltLength=="number"))throw new Error("Cannot get 'saltLength' from 'alg' argument");let r=Fs.createPssParams(t.hash,t.saltLength);if(!r)throw new Error("Cannot create PSS parameters");return new w({algorithm:mt,parameters:A.serialize(r)})}else return new w({algorithm:mt,parameters:null})}return null}toWebAlgorithm(t){switch(t.algorithm){case Ke:return{name:"RSASSA-PKCS1-v1_5"};case vr:return{name:"RSASSA-PKCS1-v1_5",hash:{name:"SHA-1"}};case br:return{name:"RSASSA-PKCS1-v1_5",hash:{name:"SHA-256"}};case Ar:return{name:"RSASSA-PKCS1-v1_5",hash:{name:"SHA-384"}};case Sr:return{name:"RSASSA-PKCS1-v1_5",hash:{name:"SHA-512"}};case mt:if(t.parameters){let r=A.parse(t.parameters,gt);return{name:"RSA-PSS",hash:q.resolve(Ri).toWebAlgorithm(r.hashAlgorithm),saltLength:r.saltLength}}else return{name:"RSA-PSS"}}return null}};Za=Fs=Di([nt()],Za);q.registerSingleton(xr,Za);var Ya=class{toAsnAlgorithm(t){switch(t.name.toLowerCase()){case"sha-1":return new w({algorithm:Mt});case"sha-256":return new w({algorithm:Ht});case"sha-384":return new w({algorithm:Ut});case"sha-512":return new w({algorithm:$t})}return null}toWebAlgorithm(t){switch(t.algorithm){case Mt:return{name:"SHA-1"};case Ht:return{name:"SHA-256"};case Ut:return{name:"SHA-384"};case $t:return{name:"SHA-512"}}return null}};Ya=Di([nt()],Ya);q.registerSingleton(xr,Ya);var Un=class Ln{static{this.namedCurveSize=new Map}static{this.defaultNamedCurveSize=32}addPadding(t,r){let i=_(r),n=new Uint8Array(t);return n.set(i,t-i.length),n.buffer}removePadding(t,r=!1){let i=_(t);for(let n=0;n<i.length;n++)if(i[n]){i=i.slice(n);break}if(r&&i[0]>127){let n=new Uint8Array(i.length+1);return n.set(i,1),n.buffer}return i.buffer}toAsnSignature(t,r){if(t.name==="ECDSA"){let i=t.namedCurve,n=Ln.namedCurveSize.get(i)||Ln.defaultNamedCurveSize,s=new fi,o=_(r);return s.r=this.removePadding(o.slice(0,n),!0),s.s=this.removePadding(o.slice(n,n+n),!0),A.serialize(s)}return null}toWebSignature(t,r){if(t.name==="ECDSA"){let i=A.parse(r,fi),n=t.namedCurve,s=Ln.namedCurveSize.get(n)||Ln.defaultNamedCurveSize,o=this.addPadding(s,this.removePadding(i.r)),a=this.addPadding(s,this.removePadding(i.s));return $i(o,a)}return null}},Fa="1.3.101.110",xf="1.3.101.111",za="1.3.101.112",Bf="1.3.101.113",Qa=class{toAsnAlgorithm(t){let r=null;switch(t.name.toLowerCase()){case"ed25519":r=za;break;case"x25519":r=Fa;break;case"eddsa":switch(t.namedCurve.toLowerCase()){case"ed25519":r=za;break;case"ed448":r=Bf}break;case"ecdh-es":switch(t.namedCurve.toLowerCase()){case"x25519":r=Fa;break;case"x448":r=xf}}return r?new w({algorithm:r}):null}toWebAlgorithm(t){switch(t.algorithm){case za:return{name:"Ed25519"};case Bf:return{name:"EdDSA",namedCurve:"Ed448"};case Fa:return{name:"X25519"};case xf:return{name:"ECDH-ES",namedCurve:"X448"}}return null}};Qa=Di([nt()],Qa);q.registerSingleton(xr,Qa);var ec=class{toAsnAlgorithm(t){let r=null;switch(t.name.toLowerCase()){case"ml-dsa-44":r=hi;break;case"ml-dsa-65":r=pi;break;case"ml-dsa-87":r=mi}return r?new w({algorithm:r}):null}toWebAlgorithm(t){switch(t.algorithm){case hi:return{name:"ML-DSA-44"};case pi:return{name:"ML-DSA-65"};case mi:return{name:"ML-DSA-87"}}return null}};ec=Di([nt()],ec);q.registerSingleton(xr,ec);var tc=class{toAsnAlgorithm(t){let r=null;switch(t.name.toLowerCase()){case"slh-dsa-sha2-128s":r=gi;break;case"slh-dsa-sha2-128f":r=yi;break;case"slh-dsa-sha2-192s":r=vi;break;case"slh-dsa-sha2-192f":r=bi;break;case"slh-dsa-sha2-256s":r=Ai;break;case"slh-dsa-sha2-256f":r=Si;break;case"slh-dsa-shake-128s":r=wi;break;case"slh-dsa-shake-128f":r=_i;break;case"slh-dsa-shake-192s":r=Ei;break;case"slh-dsa-shake-192f":r=Ci;break;case"slh-dsa-shake-256s":r=Ii;break;case"slh-dsa-shake-256f":r=xi}return r?new w({algorithm:r}):null}toWebAlgorithm(t){switch(t.algorithm){case gi:return{name:"SLH-DSA-SHA2-128s"};case yi:return{name:"SLH-DSA-SHA2-128f"};case vi:return{name:"SLH-DSA-SHA2-192s"};case bi:return{name:"SLH-DSA-SHA2-192f"};case Ai:return{name:"SLH-DSA-SHA2-256s"};case Si:return{name:"SLH-DSA-SHA2-256f"};case wi:return{name:"SLH-DSA-SHAKE-128s"};case _i:return{name:"SLH-DSA-SHAKE-128f"};case Ei:return{name:"SLH-DSA-SHAKE-192s"};case Ci:return{name:"SLH-DSA-SHAKE-192f"};case Ii:return{name:"SLH-DSA-SHAKE-256s"};case xi:return{name:"SLH-DSA-SHAKE-256f"}}return null}};tc=Di([nt()],tc);q.registerSingleton(xr,tc);var lx=class extends Xt{static{this.NAME="PKCS#10 Certificate Request"}#e;#t;#i;#n;#s;#o;#a;#r;get subjectName(){return this.#t||(this.#t=new Ir(this.asn.certificationRequestInfo.subject)),this.#t}get subject(){return this.#i||(this.#i=this.subjectName.toString()),this.#i}get signatureAlgorithm(){if(!this.#n){let e=q.resolve(Ri);this.#n=e.toWebAlgorithm(this.asn.signatureAlgorithm)}return this.#n}get signature(){return this.#s||(this.#s=this.asn.signature),this.#s}get publicKey(){return this.#o||(this.#o=new Oi(this.asn.certificationRequestInfo.subjectPKInfo,this.parseOptions)),this.#o}get attributes(){return this.#a||(this.#a=this.asn.certificationRequestInfo.attributes.map(e=>oc.create(A.serialize(e),this.parseOptions))),this.#a}get extensions(){if(!this.#r){this.#r=[];let e=this.getAttribute(Tn);e instanceof Mf&&(this.#r=e.items)}return this.#r}get tbs(){return this.#e||(this.#e=this.asn.certificationRequestInfoRaw||A.serialize(this.asn.certificationRequestInfo)),this.#e}constructor(e,t){let r=Xt.isAsnEncoded(e)?[e,Cr,t]:[e,t];super(r[0],r[1],r[2]),this.tag=yt.CertificateRequestTag}onInit(e){}getAttribute(e){for(let t of this.attributes)if(t.type===e)return t;return null}getAttributes(e){return this.attributes.filter(t=>t.type===e)}getExtension(e){for(let t of this.extensions)if(t.type===e)return t;return null}getExtensions(e){return this.extensions.filter(t=>t.type===e)}async verify(e=we.get()){let t={...this.publicKey.algorithm,...this.signatureAlgorithm},r=await this.publicKey.export(t,["verify"],e),i=q.resolveAll(Js).reverse(),n=null;for(let s of i)if(n=s.toWebSignature(t,this.signature),n)break;if(!n)throw Error("Cannot convert WebCrypto signature value to ASN.1 format");return await e.subtle.verify(this.signatureAlgorithm,r,n,this.tbs)}toTextObject(){let e=this.toTextObjectEmpty(),t=A.parse(this.rawData,Cr,this.parseOptions),r=t.certificationRequestInfo,i=new V("",{Version:`${Yi[r.version]} (${r.version})`,Subject:this.subject,"Subject Public Key Info":this.publicKey});if(this.attributes.length){let n=new V("");for(let s of this.attributes){let o=s.toTextObject();n[o[V.NAME]]=o}i.Attributes=n}return e.Data=i,e.Signature=new V("",{Algorithm:Pi.serializeAlgorithm(t.signatureAlgorithm),"":t.signature}),e}};var Xs=class extends Xt{static{this.NAME="Certificate"}#e;#t;#i;#n;#s;#o;#a;#r;#u;#l;#c;#f;get publicKey(){return this.#f||(this.#f=new Oi(this.asn.tbsCertificate.subjectPublicKeyInfo,this.parseOptions)),this.#f}get serialNumber(){return this.#t||(this.#t=um(this.asn.tbsCertificate.serialNumber)),this.#t}get subjectName(){return this.#i||(this.#i=new Ir(this.asn.tbsCertificate.subject)),this.#i}get subject(){return this.#n||(this.#n=this.subjectName.toString()),this.#n}get issuerName(){return this.#s||(this.#s=new Ir(this.asn.tbsCertificate.issuer)),this.#s}get issuer(){return this.#o||(this.#o=this.issuerName.toString()),this.#o}get notBefore(){if(!this.#a){let e=this.asn.tbsCertificate.validity.notBefore.utcTime||this.asn.tbsCertificate.validity.notBefore.generalTime;if(!e)throw new Error("Cannot get 'notBefore' value");this.#a=e}return this.#a}get notAfter(){if(!this.#r){let e=this.asn.tbsCertificate.validity.notAfter.utcTime||this.asn.tbsCertificate.validity.notAfter.generalTime;if(!e)throw new Error("Cannot get 'notAfter' value");this.#r=e}return this.#r}get signatureAlgorithm(){if(!this.#u){let e=q.resolve(Ri);this.#u=e.toWebAlgorithm(this.asn.signatureAlgorithm)}return this.#u}get signature(){return this.#l||(this.#l=this.asn.signatureValue),this.#l}get extensions(){return this.#c||(this.#c=[],this.asn.tbsCertificate.extensions&&(this.#c=this.asn.tbsCertificate.extensions.map(e=>De.create(A.serialize(e),this.parseOptions)))),this.#c}get tbs(){return this.#e||(this.#e=this.asn.tbsCertificateRaw||A.serialize(this.asn.tbsCertificate)),this.#e}constructor(e,t){let r=Xt.isAsnEncoded(e)?[e,Re,t]:[e,t];super(r[0],r[1],r[2]),this.tag=yt.CertificateTag}onInit(e){}getExtension(e){for(let t of this.extensions)if(typeof e=="string"){if(t.type===e)return t}else if(t instanceof e)return t;return null}getExtensions(e){return this.extensions.filter(t=>typeof e=="string"?t.type===e:t instanceof e)}async verify(e={},t=we.get()){let r,i,n=e.publicKey;try{if(!n)r={...this.publicKey.algorithm,...this.signatureAlgorithm},i=await this.publicKey.export(r,["verify"],t);else if("publicKey"in n)r={...n.publicKey.algorithm,...this.signatureAlgorithm},i=await n.publicKey.export(r,["verify"],t);else if(n instanceof Oi)r={...n.algorithm,...this.signatureAlgorithm},i=await n.export(r,["verify"],t);else if(P(n)){let c=new Oi(n);r={...c.algorithm,...this.signatureAlgorithm},i=await c.export(r,["verify"],t)}else r={...n.algorithm,...this.signatureAlgorithm},i=n}catch{return!1}let s=q.resolveAll(Js).reverse(),o=null;for(let c of s)if(o=c.toWebSignature(r,this.signature),o)break;if(!o)throw Error("Cannot convert ASN.1 signature value to WebCrypto format");let a=await t.subtle.verify(this.signatureAlgorithm,i,o,this.tbs);if(e.signatureOnly)return a;{let c=(e.date||new Date).getTime();return a&&this.notBefore.getTime()<c&&c<this.notAfter.getTime()}}async getThumbprint(e,t){let r,i="SHA-1";return e&&(typeof e=="object"&&"subtle"in e?r=e:(i=e,r=t)),r??=we.get(),await r.subtle.digest(i,this.rawData)}async isSelfSigned(e=we.get()){return this.subjectName.matchingKey===this.issuerName.matchingKey&&await this.verify({signatureOnly:!0},e)}toTextObject(){let e=this.toTextObjectEmpty(),t=A.parse(this.rawData,Re,this.parseOptions),r=t.tbsCertificate,i=new V("",{Version:`${Yi[r.version]} (${r.version})`,"Serial Number":r.serialNumber,"Signature Algorithm":Pi.serializeAlgorithm(r.signature),Issuer:this.issuer,Validity:new V("",{"Not Before":r.validity.notBefore.getTime(),"Not After":r.validity.notAfter.getTime()}),Subject:this.subject,"Subject Public Key Info":this.publicKey});if(r.issuerUniqueID&&(i["Issuer Unique ID"]=r.issuerUniqueID),r.subjectUniqueID&&(i["Subject Unique ID"]=r.subjectUniqueID),this.extensions.length){let n=new V("");for(let s of this.extensions){let o=s.toTextObject();n[o[V.NAME]]=o}i.Extensions=n}return e.Data=i,e.Signature=new V("",{Algorithm:Pi.serializeAlgorithm(t.signatureAlgorithm),"":t.signatureValue}),e}},rc=class extends Array{#e;constructor(e,t){if(super(),Xt.isAsnEncoded(e))this.import(e,t);else if(e instanceof Xs)this.push(e);else if(Array.isArray(e))for(let r of e)this.push(r)}export(e){let t=new We;t.version=1,t.encapContentInfo.eContentType=ua,t.encapContentInfo.eContent=new Lt({single:new K}),t.certificates=new gr(this.map(n=>new ht({certificate:A.parse(n.rawData,Re,this.#e)})));let r=new Te({contentType:mn,content:A.serialize(t)}),i=A.serialize(r);return e==="raw"?i:this.toString(e)}import(e,t){let r=Xt.toArrayBuffer(e),i=A.parse(r,Te,t);if(Nf(r),i.contentType!==mn)throw new TypeError("Cannot parse CMS package. Incoming data is not a SignedData object.");let n=A.parse(i.content,We,t),s=[];for(let o of n.certificates||[])o.certificate&&s.push(new Xs(o.certificate,t));this.clear();for(let o of s)this.push(o);this.#e=t}clear(){for(;this.pop(););}toString(e="pem"){let t=this.export("raw");switch(e){case"pem":return yt.encode(t,"CMS");case"pem-chain":return this.map(r=>r.toString("pem")).join(`
`);case"asn":return A.toString(t,this.#e);case"hex":return O.encode(t);case"base64":return Me.encode(t);case"base64url":return ct.encode(t);case"text":return Pi.serialize(this.toTextObject());default:throw TypeError("Argument 'format' is unsupported value")}}toTextObject(){let e=A.parse(this.export("raw"),Te,this.#e),t=A.parse(e.content,We,this.#e);return new V("X509Certificates",{"Content Type":Jt.toString(e.contentType),Content:new V("",{Version:`${na[t.version]} (${t.version})`,Certificates:new V("",{Certificate:this.map(r=>r.toTextObject())})})})}},Wm=class extends Error{constructor(e){let{code:t,rejections:r=[],rejectionsTruncated:i=!1,limit:n}=e;super(t==="NO_PATH"?"Cannot build a certificate chain to a trusted anchor. No path found.":`Cannot build a certificate chain to a trusted anchor. Limit exceeded: ${n}.`),this.name="X509ChainBuildError",this.code=t,this.limit=n,this.rejections=Object.freeze(r.slice(0,64).map(s=>Object.freeze({...s}))),this.rejectionsTruncated=i||r.length>64}};function Mn(e,t){let r=e[`${t}Name`];if(r instanceof Ir)return r.matchingKey;let{tbsCertificate:i}=A.parse(e.rawData,Re,ze);return new Ir(i[t]).matchingKey}var Km=class{static{this.defaultLimits=Object.freeze({maxDepth:16,maxSearchSteps:1e4})}constructor(e={}){this.certificates=[],e.certificates&&(this.certificates=e.certificates)}async build(e,t=we.get()){let r=new rc(e),i=e;for(;i=await this.findIssuer(i,t);){let n=await i.getThumbprint(t);for(let s of r){let o=await s.getThumbprint(t);if(at(n,o))throw new Error("Cannot build a certificate chain. Circular dependency.")}r.push(i)}return r}async buildToAnchor(e,t,r=we.get()){return qm(e,this.certificates.slice(),t,r)}async findIssuer(e,t=we.get()){let r=Mn(e,"issuer");if(!(Mn(e,"subject")===r&&await e.verify({signatureOnly:!0},t))){let i=e.getExtension(ur);for(let n of this.certificates)if(Mn(n,"subject")===r){if(i){if(i.keyId){let s=n.getExtension(Qr);if(s&&s.keyId!==i.keyId)continue}else if(i.certId){let s=n.getExtension(fn);if(s&&!(i.certId.serialNumber===n.serialNumber&&at(A.serialize(i.certId.name),A.serialize(s))))continue}}try{let s={...n.publicKey.algorithm,...e.signatureAlgorithm},o=await n.publicKey.export(s,["verify"],t);if(!await e.verify({publicKey:o,signatureOnly:!0},t))continue}catch{continue}return n}}return null}};function Gm(e){if(!e||typeof e!="object")return!1;let t=e,r=(i,n)=>{for(let s=e;s;s=Object.getPrototypeOf(s)){let o=Object.getOwnPropertyDescriptor(s,i);if(o)return typeof o.get=="function"||"value"in o&&n(o.value)}return!1};return P(t.rawData)&&typeof t.getExtension=="function"&&typeof t.verify=="function"&&r("subject",i=>typeof i=="string")&&r("issuer",i=>typeof i=="string")&&r("publicKey",i=>!!i&&typeof i=="object"&&"export"in i&&typeof i.export=="function")&&r("signatureAlgorithm",i=>!!i&&typeof i=="object")}async function qm(e,t,r,i){let n=r?.trustAnchors;if(n==null||Array.isArray(n)&&!n.length)throw new TypeError("At least one trust anchor is required.");let s=Array.isArray(n)?n.slice():[n],o={...Km.defaultLimits};for(let x of["maxDepth","maxSearchSteps"]){let L=r.limits?.[x];if(L!==void 0){if(!Number.isSafeInteger(L)||L<=0)throw new RangeError(`${x} must be a positive safe integer.`);o[x]=L}}let a=r.signal,c=0,l=async()=>{a?.throwIfAborted(),a&&++c%64===0&&(await new Promise(x=>setTimeout(x,0)),a.throwIfAborted())};a?.throwIfAborted();let f=new Map,g=(x,L=!1)=>{let Y=O.encode(x.rawData),F=f.get(Y);return F?L&&(F.anchor=!0):(F={certificate:x,id:Y,anchor:L},f.set(Y,F)),F},I=g(e);for(let[x,L]of s.entries()){if(await l(),a?.throwIfAborted(),!Gm(L))throw new TypeError(`trustAnchors[${x}] must be an X509Certificate.`);g(L,!0)}if(I.anchor)return a?.throwIfAborted(),new rc(e);for(let x of t)await l(),g(x);let W=new Map;for(let x of f.values()){await l();try{x.aki=x.certificate.getExtension(ur)?.keyId,x.ski=x.certificate.getExtension(Qr)?.keyId}catch{}let L=Mn(x.certificate,"subject"),Y=W.get(L);Y?Y.push(x):W.set(L,[x])}let Zt=new Map,$n=x=>{let L=Zt.get(x);if(!L){let Y=F=>F.anchor?0:x.aki&&x.aki===F.ski?1:2;L=(W.get(Mn(x.certificate,"issuer"))||[]).slice().sort((F,xe)=>Y(F)-Y(xe)||(F.id<xe.id?-1:F.id>xe.id?1:0)),Zt.set(x,L)}return{node:x,candidates:L,next:0}},Br=[],ji=!1,kr=x=>{Br.length<64?Br.push(x):ji=!0},Wn=x=>new Wm(x?{code:"LIMIT_EXCEEDED",limit:x,rejections:Br,rejectionsTruncated:ji}:{code:"NO_PATH",rejections:Br,rejectionsTruncated:ji}),Kn=new Map,Zs=async(x,L)=>{let Y=Kn.get(x);Y||(Y=new Map,Kn.set(x,Y));let F=Y.get(L);if(!F){try{let xe={...L.certificate.publicKey.algorithm,...x.certificate.signatureAlgorithm},Gn=await L.certificate.publicKey.export(xe,["verify"],i);a?.throwIfAborted(),F=await x.certificate.verify({publicKey:Gn,signatureOnly:!0},i)?{ok:!0}:{ok:!1,reason:"SIGNATURE_INVALID"}}catch(xe){a?.throwIfAborted(),F={ok:!1,reason:"VERIFICATION_ERROR",cause:xe}}a?.throwIfAborted(),Y.set(L,F)}return F},Yt=[I],Li=new Set(Yt),Qt=[$n(I)],Vi=0,Nr=!1;for(;Qt.length;){await l(),a?.throwIfAborted();let x=Qt[Qt.length-1];if(x.next===x.candidates.length){x.candidates.length||kr({certificate:x.node.certificate,reason:"NO_ISSUER"}),Qt.pop(),Li.delete(x.node),Yt.pop();continue}if(Vi===o.maxSearchSteps)throw Wn("maxSearchSteps");Vi++;let L=x.candidates[x.next++],Y={certificate:x.node.certificate,candidate:L.certificate};if(Li.has(L)){kr({...Y,reason:"CYCLE"});continue}let F=await Zs(x.node,L);if(a?.throwIfAborted(),!F.ok){kr({...Y,reason:F.reason,cause:F.cause});continue}if(Yt.length===o.maxDepth){Nr=!0,kr({...Y,reason:"DEPTH"});continue}if(Yt.push(L),L.anchor)return new rc(Yt.map(xe=>xe.certificate));Li.add(L),Qt.push($n(L))}throw Wn(Nr?"maxDepth":void 0)}De.register(tn,ic);De.register(an,Tm);De.register(cn,Dm);De.register(Qr,jm);De.register(ur,Pm);De.register(fn,nc);De.register(on,Vm);De.register(en,Mm);De.register(Ns,Hm);oc.register(Ka,Um);oc.register(Tn,Mf);q.registerSingleton(Js,$m);q.registerSingleton(Js,Un);Un.namedCurveSize.set("P-256",32);Un.namedCurveSize.set("K-256",32);Un.namedCurveSize.set("P-384",48);Un.namedCurveSize.set("P-521",66);function Fm(e){let t=new Xs(e),r=t.getExtension(nc)?.names.items||[];return{subject:t.subject,issuer:t.issuer,serial:t.serialNumber,from:t.notBefore,to:t.notAfter,san:r.map(i=>i.type+": "+i.value),ca:!!t.getExtension(ic)?.ca,algo:t.signatureAlgorithm,pk:t.publicKey.algorithm}}return nd(zm);})();
/*! Bundled license information:

reflect-metadata/ReflectLite.js:
  (*! *****************************************************************************
  Copyright (C) Microsoft. All rights reserved.
  Licensed under the Apache License, Version 2.0 (the "License"); you may not use
  this file except in compliance with the License. You may obtain a copy of the
  License at http://www.apache.org/licenses/LICENSE-2.0
  
  THIS CODE IS PROVIDED ON AN *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
  KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED
  WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE,
  MERCHANTABLITY OR NON-INFRINGEMENT.
  
  See the Apache Version 2.0 License for specific language governing permissions
  and limitations under the License.
  ***************************************************************************** *)

asn1js/build/index.js:
  (*!
   * Copyright (c) 2014, GMO GlobalSign
   * Copyright (c) 2015-2022, Peculiar Ventures
   * All rights reserved.
   * 
   * Author 2014-2019, Yury Strozhevsky
   * 
   * Redistribution and use in source and binary forms, with or without modification,
   * are permitted provided that the following conditions are met:
   * 
   * * Redistributions of source code must retain the above copyright notice, this
   *   list of conditions and the following disclaimer.
   * 
   * * Redistributions in binary form must reproduce the above copyright notice, this
   *   list of conditions and the following disclaimer in the documentation and/or
   *   other materials provided with the distribution.
   * 
   * * Neither the name of the copyright holder nor the names of its
   *   contributors may be used to endorse or promote products derived from
   *   this software without specific prior written permission.
   * 
   * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
   * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
   * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
   * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
   * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
   * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
   * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
   * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
   * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
   * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
   * 
   *)

tslib/tslib.es6.js:
  (*! *****************************************************************************
  Copyright (c) Microsoft Corporation.
  
  Permission to use, copy, modify, and/or distribute this software for any
  purpose with or without fee is hereby granted.
  
  THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
  REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
  AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
  INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
  LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR
  OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
  PERFORMANCE OF THIS SOFTWARE.
  ***************************************************************************** *)

@peculiar/x509/build/index.js:
  (*!
   * MIT License
   * 
   * Copyright (c) Peculiar Ventures. All rights reserved.
   * 
   * Permission is hereby granted, free of charge, to any person obtaining a copy
   * of this software and associated documentation files (the "Software"), to deal
   * in the Software without restriction, including without limitation the rights
   * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
   * copies of the Software, and to permit persons to whom the Software is
   * furnished to do so, subject to the following conditions:
   * 
   * The above copyright notice and this permission notice shall be included in all
   * copies or substantial portions of the Software.
   * 
   * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
   * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
   * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
   * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
   * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
   * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
   * SOFTWARE.
   * 
   *)
*/


self.onmessage=async({data})=>{
 try{
  const text=new TextDecoder().decode(data);
  if(/PRIVATE KEY/i.test(text))throw Error();
  const re=/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
  const parts=Array.from(text.matchAll(re));
  if(parts.length>12||parts.length&&text.replace(re,'').trim())throw Error();
  const chunks=parts.length?parts.map(m=>Uint8Array.from(atob(m[1].replace(/\s/g,'')),x=>x.charCodeAt(0))):[data];
  const result=[];
  for(const bytes of chunks){
   if(bytes.length>131072||bytes[0]!==48)throw Error();
   const c=HubX509.parse(bytes);
   if(!Number.isFinite(+c.from)||!Number.isFinite(+c.to)||c.to<c.from)throw Error();
   const fp=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join(':').toUpperCase();
   result.push({...c,fp});
  }
  self.postMessage(result)
 }catch{self.postMessage({error:'공개 인증서만 입력하세요. PEM 경계, DER 형식, 개인키 포함 여부와 개수(최대 12개)를 확인하세요.'})}
};

}
// Browser-only engineering tools. Nothing entered here is persisted.
function engineeringTool(kind){
 const root=$('page'),cert=kind==='cert',title=cert?'인증서 분석기':'TMSH 명령어 사전';
 document.title=title+' | F5 Solution Hub';
 root.innerHTML=`<article class="et"><div class="et-head"><div><small>F5　/　ENGINEERING TOOLS</small><h1>${title}</h1><p>${cert?'인증서의 만료일, 발급자, SAN과 갱신 일정을 확인하세요.':'BIG-IP 초기 구축 가이드 · 구성 예시와 확인 명령을 단계별로 살펴보세요.'}</p></div><button id="etPrint">인쇄 / PDF</button></div><div id="etBody"></div></article>`;
 $('etPrint').onclick=()=>window.print();
 if(cert)hubCertUI($('etBody'));else hubTmshUI($('etBody'));
}
function hubCertUI(el){
 const day=86400000,schedule=[['2020-09-01',398,398],['2026-03-15',200,200],['2027-03-15',100,100],['2029-03-15',47,10]];
 const iso=d=>new Date(d).toISOString().slice(0,10),rule=d=>schedule.filter(r=>r[0]<=d).at(-1),today=iso(Date.now());
 const date=d=>new Date(d).toISOString().slice(0,19).replace('T',' ')+' UTC';
 const current=rule(today),next=schedule.find(r=>r[0]>today);
 el.innerHTML=`<div class="et-cols"><section><h2>인증서 입력</h2>
 <p>브라우저에서만 분석합니다. 서버에 전송하거나 저장하지 않습니다.</p>
 <label class="et-drop" id="etDrop">${icon('file')}<b>인증서 파일 선택 또는 끌어놓기</b><span>PEM · CRT · CER · DER　/　최대 1 MB</span><input type="file" id="etFile" accept=".pem,.cer,.crt,.der" aria-label="인증서 파일 선택"></label>
 <label for="etPem">또는 PEM 붙여넣기 · 체인 최대 12개</label>
 <textarea id="etPem" spellcheck="false" autocomplete="off" placeholder="-----BEGIN CERTIFICATE-----&#10;…&#10;-----END CERTIFICATE-----" maxlength="1048576"></textarea>
 <p class="et-warn">개인키, 비밀번호, PFX/P12 파일은 입력하지 마세요.</p>
 <div class="et-row"><button class="et-primary" id="etRun">분석하기</button><button id="etDemo">예시 보기</button><button id="etClear">초기화</button></div><div id="etStatus" role="status"></div></section>
 <section><h2>공개 TLS 인증서 유효기간 단축</h2>
 <div class="et-stat"><span>현재 발급 상한 <strong>${current[1]}일</strong></span><span>${next?next[0]+'부터':'도메인 검증 재사용'} <strong>${next?next[1]:current[2]}일</strong></span></div>
 <table><thead><tr><th>발급일 기준</th><th>최대 유효기간</th><th>도메인·IP 검증<br>재사용 한도</th></tr></thead><tbody>${schedule.map(([d,n,r],i)=>`<tr class="${current[0]===d?'et-now':''}"><td>${i?d+'부터':'2026-03-15 이전¹'}${current[0]===d?' · 현재':''}</td><td>${n}일</td><td>${r}일</td></tr>`).join('')}</tbody></table>
 <p>¹ 단축 직전 기준입니다. 신규 발급과 갱신에 적용하며 기존 인증서의 만료일은 그대로입니다. 사설 CA와 자체 서명 인증서는 별도 정책을 확인하세요.</p>
 <p>2029년부터 유효기간은 47일, 검증 재사용은 10일입니다. ACME 자동화 시 도메인 검증도 함께 준비하세요.</p>
 <a href="https://cabforum.org/working-groups/server/baseline-requirements/requirements/" target="_blank" rel="noopener">CA/B Forum TLS BR 3.2.2.4 · 4.2.1 · 6.3.2 ↗</a></section></div>
 <div id="etOutput" aria-live="polite"></div>
 <section><h2>갱신 일정 계산</h2><div class="et-row"><label>발급 예정일 (UTC)<input type="date" id="etIssue" min="2026-03-15" max="2099-12-31" value="${today}"></label><label>만료 전 준비 기간<select id="etLead">${[30,21,14,7].map(n=>`<option value="${n}">${n}일</option>`).join('')}</select></label><b id="etPlan"></b></div><p>발급 시점부터 상한 일수를 더한 예상치입니다. 실제 운영은 인증서의 Not After를 기준으로 하세요.</p></section>
 <section><h2>BIG-IP 교체 전후 체크리스트</h2><ol><li>Client SSL 프로파일과 SNI별 연결 정보를 확인하고 기존 인증서·키·체인 조합을 기록합니다.</li><li>신규 인증서와 키 일치 여부를 안전한 키 관리 환경에서 확인합니다. 중간 CA 체인을 준비하고 새 이름으로 등록합니다.</li><li>대상 프로파일 적용 후 외부에서 호스트명별 TLS 연결, 제공 체인과 만료일을 확인합니다.</li><li>HA 동기화와 양쪽 장비의 인증서 상태를 확인합니다. 검증 실패 시 기존 조합으로 복구합니다.</li></ol><pre>tmsh list ltm profile client-ssl cert-key-chain
tmsh list sys file ssl-cert</pre></section>`;
 const out=$('etOutput'),status=$('etStatus'),pem=$('etPem'),file=$('etFile'),lead=$('etLead'),issue=$('etIssue');
 let rows=[],worker,timer,serial=0;
 window.addEventListener("hashchange",()=>{reset();pem.value="";file.value=""},{once:true});
 function reset(){serial++;worker?.terminate();clearTimeout(timer);rows=[];out.textContent='';status.textContent=''}
 function plan(){
   const d=issue.value,r=rule(d);
   if(!d||!issue.validity.valid||!r){$('etPlan').textContent='2026-03-15 이후의 날짜를 선택하세요.';return}
   const end=Date.parse(d)+r[1]*day;
   $('etPlan').textContent=`최대 ${r[1]}일 · 예상 만료 ${iso(end)} · 준비 시작 ${iso(end-lead.value*day)}`
 }
 function render(){
   const now=Date.now();
   out.innerHTML=rows.map((c,i)=>{
    const left=(c.to-now)/day,days=Math.ceil((c.to-c.from)/day),r=rule(iso(c.from));
    const state=now<c.from?'사용 시작 전':left<=0?'만료':left<1?'24시간 미만':`${Math.floor(left)}일 남음`;
    const advice=c.ca||c.issuer===c.subject?'CA 또는 자체 발급 가능성 · 공개 TLS 상한 비교 제외':!r?'정책 기간 확인 필요':`유효 시작일 기준 참고 상한 ${r[1]}일 · ${days>r[1]?'상한 초과 가능성, 실제 발급일과 CA 정책 확인':'기간 범위 이내'}`;
    const fields=[['주체 (Subject)',c.subject],['발급자 (Issuer)',c.issuer],['대체 이름 (SAN)',c.san.join(' · ')||'없음'],['유효 시작',date(c.from)],['만료',date(c.to)],['전체 기간',days+'일 (일 단위 올림)'],['갱신 준비',iso(c.to-lead.value*day)+' UTC'],['공개키',[c.pk.name,c.pk.modulusLength?c.pk.modulusLength+' bit':c.pk.namedCurve].filter(Boolean).join(' · ')],['서명',[c.algo.name,c.algo.hash?.name].filter(Boolean).join(' / ')],['일련번호',c.serial],['SHA-256 지문',c.fp]];
    return `<section><div class="et-row"><h2>${String(i+1).padStart(2,'0')}　${c.ca?'CA 인증서':'최종 인증서'}</h2><strong class="${left<=lead.value||now<c.from?'et-warn':'et-ok'}">${state}</strong></div><p>${advice}</p><dl>${fields.map(([k,v])=>`<dt>${k}</dt><dd>${esc(v||'—')}</dd>`).join('')}</dl></section>`
   }).join('')+(rows.length?'<p>입력 순서로 표시합니다. 실제 발급일과 유효 시작일은 다를 수 있습니다. 신뢰 체인, 서명 유효성, 폐기 여부, 개인키 일치는 검사하지 않습니다.</p>':'');
 }
 function analyze(bytes,label){
  reset();if(!bytes.length||bytes.length>1048576){status.textContent='1 MB 이하의 인증서를 선택하세요.';return}
  status.textContent='분석 중…';
  const url=URL.createObjectURL(new Blob(['('+hubCertWorker.toString()+')()'],{type:'text/javascript'}));
  try{
   worker=new Worker(url);
   const fail=()=>{reset();status.textContent='분석할 수 없습니다. PEM 또는 DER 인증서 형식을 확인하세요.'};
   worker.onerror=fail;
   worker.onmessage=e=>{
    clearTimeout(timer);worker.terminate();
    if(e.data.error){status.textContent=e.data.error;return}
    rows=e.data;status.textContent=label+' · '+rows.length+'개 분석 완료';render()
   };
   timer=setTimeout(fail,8000);worker.postMessage(bytes,[bytes.buffer])
  }catch{status.textContent='브라우저가 로컬 분석을 차단했습니다.'}finally{URL.revokeObjectURL(url)}
 }
 async function readFile(f){
   reset();pem.value='';if(!f)return;
   if(f.size>1048576||/\.(key|pfx|p12)$/i.test(f.name)){status.textContent='1 MB 이하의 공개 인증서만 선택하세요.';return}
   const id=serial;
   try{const buf=await f.arrayBuffer();if(id===serial&&el.isConnected)analyze(new Uint8Array(buf),'파일')}catch{status.textContent='파일 읽기 실패'}
 }
 pem.oninput=()=>{reset();file.value='';if(/PRIVATE KEY/i.test(pem.value)){pem.value='';status.textContent='개인키가 포함되어 입력을 지웠습니다.'}};
 file.onchange=()=>{readFile(file.files[0]);file.value=''};
 const drop=$('etDrop');drop.ondragover=e=>e.preventDefault();drop.ondrop=e=>{e.preventDefault();readFile(e.dataTransfer.files[0])};
 $('etRun').onclick=()=>{if(pem.value.trim())analyze(new TextEncoder().encode(pem.value),'PEM');else if(!rows.length)file.click()};
 $('etDemo').onclick=()=>{pem.value="-----BEGIN CERTIFICATE-----\nMIIDQTCCAimgAwIBAgIUS2VAqdNOhH9aKlzU3MaqqMwerFQwDQYJKoZIhvcNAQEL\nBQAwHDEaMBgGA1UEAwwRZGVtby5leGFtcGxlLnRlc3QwHhcNMjYxMjMxMDI0OTQ4\nWhcNMjcwMTMwMDI0OTQ4WjAcMRowGAYDVQQDDBFkZW1vLmV4YW1wbGUudGVzdDCC\nASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAL+PnZD8wBW6WtSw2HeiZo4B\nvKPg6oZE0EkieHP7JQOrQ5fk+xY/dsCDRTP0QUCvGO9ku3pZp1ZqrAAzK4IiuoR0\n0AqNecm2DSgDnrjFOOnwr+toIv+49pTsR8YkjunZ8/HmcW1wqIiTJG4nrBexAvug\nHtUd8LiZwstxmNjuFElY9zsO/QsA97izkBelLDdShtIl4m+UWWLNwvmWktKYbQ87\nLpGV3uvman8MuB6Vu6/DVqZtzYWNZOcVwKpkCARh43s3HO/ZTCSQhB+hzzCxzIOA\nykMenGihPCZGFEnIr9S9yeCfn7Ai8bQTzp4YKMdlnEhHRWoeSzFLqvH2+D3JxFkC\nAwEAAaN7MHkwHQYDVR0OBBYEFGYO+nEuD1tDEbpGdF/DX2i2b1PUMB8GA1UdIwQY\nMBaAFGYO+nEuD1tDEbpGdF/DX2i2b1PUMCwGA1UdEQQlMCOCEWRlbW8uZXhhbXBs\nZS50ZXN0gg4qLmV4YW1wbGUudGVzdDAJBgNVHRMEAjAAMA0GCSqGSIb3DQEBCwUA\nA4IBAQCmetN7iigiqcMysjEuefTvAoqs/fmz5p/6Otd3fQASetEqAMOK7msU3ykz\nOHImIkcuhumba4dPU2CYxhbK0VNebfnNOx0X3paun/lxYiPJNe8TYNvQmaRFfJqT\n6AHNUw+fjEdt8OOZLftofNZkiTxQN5J97nVWAcsSQyV/CmO49PAOQDxwR4ktIeo+\nmSQpG6KXbgGiE2xgKp9TUzVqaCOH2yxAn/0IPFYZ1y+OYGu2nbVKHODqxwU0vT7c\n+b/0wxoEV5c2r7NuGyiW3LM6Vw5eH/n1MHhhuIIO3XCjw7qkdaR5hC7ML7qPDZv+\n82H11wGQ6A4coNgvHO/P3QrewKHp\n-----END CERTIFICATE-----\n";analyze(new TextEncoder().encode(pem.value),'자체 발급 예시')};
 $('etClear').onclick=()=>{reset();file.value='';pem.value='';issue.value=today;lead.value='30';plan()};
 issue.oninput=plan;lead.onchange=()=>{plan();render()};plan();
}

function hubTmshUI(el){
 const inputs=[['host','호스트명','bigip01.lab.example'],['dns','DNS','192.0.2.53'],['ntp','NTP','192.0.2.123'],['nic','데이터 인터페이스','1.1'],['tag','VLAN ID','100'],['self','Self IP (/24)','192.0.2.10'],['gw','데이터 게이트웨이','192.0.2.1'],['vip','VIP','192.0.2.20'],['a','웹 서버 1','192.0.2.31'],['b','웹 서버 2','192.0.2.32']];
 const groups=['전체','사전 점검','시스템','네트워크','LTM','검증·저장'];
 el.innerHTML=`<section><h2>구축 기준　·　Standalone / One-arm / HTTP</h2>
 <p>TMOS 17.x BIG-IP VE, LTM 프로비저닝 완료, 관리망 접속 가능, /Common 파티션 기준입니다. Bash에서 한 줄씩 실행합니다. TMSH 안에서는 앞의 tmsh를 생략하세요.</p>
 <div class="et-path"><b>Client</b><span>→</span><b id="etVip"></b><span>→</span><b id="etSelf"></b><span>→</span><b id="etPool"></b></div>
 <p>동일 /24에서 서버로 가는 연결에 SNAT Automap을 사용합니다. 원본 클라이언트 IP 보존이 필요하면 별도 설계가 필요합니다. 이 예시는 평문 HTTP 실습용입니다.</p>
 <details open><summary>환경값 변경 · 문서용 예시 주소</summary><div class="et-fields">${inputs.map(([k,t,v])=>`<label>${t}<input id="et_${k}" value="${v}" maxlength="100" autocomplete="off" spellcheck="false"></label>`).join('')}</div>
 <div class="et-row"><button class="et-primary" id="etApply">명령어에 반영</button><button id="etDefaults">예시 복원</button></div></details><p id="etMsg" role="status"></p>
 <p class="et-warn">신규 장비 전용 · create는 재실행 시 충돌할 수 있고 modify는 즉시 반영됩니다. HA 운용 장비에 그대로 적용하지 마세요. 설정 백업은 사전에 별도 보관하세요. rSeries는 F5OS에서 포트·VLAN·Tenant 할당을 먼저 확인하세요.</p></section>
 <div class="et-bar"><input type="search" id="etFind" placeholder="명령어, 용도 검색 · 예: SNAT, NTP, 관리 IP" aria-label="TMSH 검색"><select id="etFilter" aria-label="구축 단계">${groups.map(g=>`<option>${g}</option>`).join('')}</select><button id="etMode">TMSH 형식으로 보기</button></div>
 <div id="etCount" role="status"></div><div id="etCards"></div>
 <section><h2>적용 후 운영 전환</h2><p>관리 접근 출발지 제한, 관리자 계정 분리, 인증서 교체, 원격 로그와 SNMP, 백업 반출 정책을 확인하세요. HA는 양쪽 시간·버전·VLAN 일치 여부, 전용 동기화망, Device Trust와 Device Group, 최초 동기화 방향을 별도 검토합니다.</p><p>장애 시 변경을 멈추고 설정 전후를 비교하세요. 신규 객체는 참조 관계의 역순으로 정리하고, UCS 전체 복원은 콘솔 확보와 영향 검토 후 별도 작업으로 진행하세요.</p></section>`;
 const box=$('etCards'),msg=$('etMsg'),find=$('etFind'),filter=$('etFilter'),mode=$('etMode');
 let entries=[],shell=true;
 const ip=s=>/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(s)&&s.split('.').every(x=>+x<256)&&+s.split('.')[0]>0&&+s.split('.')[0]<224&&+s.split('.')[0]!==127;
 function apply(){
 const v=Object.fromEntries(inputs.map(([k])=>[k,$('et_'+k).value.trim()]));
 const {host,dns,ntp,nic,tag,self,gw,vip,a,b}=v;
 const lan=[self,gw,vip,a,b];
 if(!host.includes('.')||!host.split('.').every(t=>/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(t)))return invalid('올바른 FQDN을 입력하세요.');
 if(!/^[1-9]\d{0,2}\.[1-9]\d{0,2}$/.test(nic)||!/^[1-9]\d{0,3}$/.test(tag)||+tag>4094)return invalid('인터페이스는 1.1 형식, VLAN ID는 1~4094입니다.');
 if(![...lan,dns,ntp].every(ip)||lan.some(x=>x.split('.').slice(0,3).join('.')!==self.split('.').slice(0,3).join('.')||/\.(0|255)$/.test(x))||new Set(lan).size!==5)return invalid('IPv4 주소를 확인하세요. Self IP, 게이트웨이, VIP, 서버는 같은 /24의 서로 다른 호스트 주소여야 합니다.');
 $('etVip').textContent='VIP '+vip+':80';$('etSelf').textContent='Automap · '+self;$('etPool').textContent=a+' / '+b;
 msg.textContent='현재 입력값을 예시에 반영했습니다. 장비에 연결하거나 실행하지 않습니다.';
 const vlan='/Common/vlan_web_'+tag,vs='/Common/vs_web_80',pool='/Common/pool_web_80',selfName='/Common/self_web_'+tag;
 entries=[
 [1,'장비와 라이선스','sys/version','버전과 프로비저닝을 확인합니다. 라이선스 출력은 외부 공유 전 마스킹하세요.','show sys version\nshow sys hardware\nshow sys license\nlist sys provision\nshow sys mcp-state'],
 [1,'HA 및 동기화 상태','cm/sync-status','Standalone 여부를 확인합니다. 기존 HA 장비이면 신규 구축 예시 적용을 중지하세요.','show cm failover-status\nshow cm sync-status\nlist cm device-group'],
 [1,'관리 IP 및 관리 경로','sys/management-ip','관리 IP 변경은 접속을 끊을 수 있습니다. 콘솔을 먼저 확보하고 DHCP 여부와 기존 기본 경로를 확인하세요. 아래는 조회만 합니다. 별도 관리망 주소와 게이트웨이는 콘솔의 초기 설정 화면에서 지정하고 접속을 검증하세요.','list sys management-ip\nlist sys management-route\nlist sys global-settings'],
 [1,'구성 백업 · UCS','sys/ucs','미저장 변경과 기존 파일을 확인한 뒤 고유한 파일명으로 백업합니다. UCS에는 민감한 정보가 포함될 수 있습니다.','list sys ucs','save sys ucs preinit_'+host.split('.')[0]+'_'+new Date().toISOString().slice(0,19).replace(/\D/g,'')+'.ucs','list sys ucs'],
 [2,'호스트명 설정','sys/global-settings','신규 구성 시 Device Trust를 설정하기 전에 확정합니다.','list sys global-settings hostname',`modify sys global-settings hostname ${host}`,'list sys global-settings hostname'],
 [2,'DNS 서버 추가','sys/dns','기존 항목과 중복되지 않을 때만 추가하세요.','list sys dns',`modify sys dns name-servers add { ${dns} }`,'list sys dns'],
 [2,'NTP 및 한국 시간대','sys/ntp','NTP 서버까지 UDP 123 통신을 확인하세요. 설정값 조회와 실제 시각 동기화는 별개입니다.','list sys ntp',`modify sys ntp servers add { ${ntp} }\nmodify sys ntp timezone Asia/Seoul`,'list sys ntp\nshow sys clock'],
 [3,'인터페이스와 기존 VLAN','net/interface','인터페이스 이름, 링크 상태, 트렁크 소속을 확인합니다. F5OS 포트 번호를 그대로 입력하지 마세요.','show net interface\nlist net trunk\nlist net vlan'],
 [3,'Untagged VLAN 생성','net/vlan','스위치 Access 또는 VE 포트 그룹이 태그를 처리하는 구성입니다. 트렁크로 태그를 직접 받는 경우에는 tagged 설계를 별도 확인하세요.','list net vlan',`create net vlan ${vlan} tag ${tag} interfaces add { ${nic} { untagged } }`,`list net vlan ${vlan}`],
 [3,'Self IP 및 Port Lockdown','net/self','데이터 VLAN에서 관리 서비스 접근을 허용하지 않습니다. HA 동기화용 Self IP에는 그대로 적용하지 마세요.','list net self',`create net self ${selfName} address ${self}/24 vlan ${vlan} allow-service none`,`list net self ${selfName}\nshow net arp`],
 [3,'기본 경로 추가 · 선택','net/route','같은 서브넷 통신에는 불필요합니다. 원격 클라이언트의 반환 경로가 필요하고 기존 TMM 기본 경로가 없을 때만 사용하세요. 관리 기본 경로와 구분합니다.','list net route\nshow net route',`create net route default gw ${gw}`,'show net route'],
 [4,'웹 서버 Pool 구성','ltm/pool','기본 TCP 모니터로 80번 연결 가능 여부를 확인합니다. 서비스 전환 전에는 실제 HTTP 경로와 정상 응답을 검사하는 모니터를 검토하세요.','list ltm pool\nlist ltm node',`create ltm pool ${pool} monitor /Common/tcp load-balancing-mode round-robin members add { ${a}:80 ${b}:80 }`,`show ltm pool ${pool} members`],
 [4,'Standard Virtual Server · SNAT','ltm/virtual','VIP 중복, VLAN과 Pool 상태를 확인합니다. 아래 명령으로 HTTP 서비스가 즉시 열리므로 격리된 실습망에서 사용하세요.','list ltm virtual one-line',`create ltm virtual ${vs} destination ${vip}:80 ip-protocol tcp profiles add { /Common/tcp /Common/http } pool ${pool} source-address-translation { type automap } vlans add { ${vlan} } vlans-enabled`,`list ltm virtual ${vs}\nshow ltm virtual ${vs}`],
 [5,'접속 및 분산 결과 확인','ltm/virtual',`클라이언트에서 http://${vip}/ 접속 후 Virtual Server 연결 수와 두 멤버의 통계를 비교하세요. Pool이 정상이어도 HTTP 응답은 별도로 확인합니다.`,`show ltm virtual ${vs}\nshow ltm pool ${pool} members\nshow net arp`],
 [5,'설정 저장 및 저장본 검사','sys/config','다른 작업자의 미저장 변경이 없는지 확인합니다. save 후 load sys config verify는 디스크 구성 파일을 검사하며 서비스 정상 여부는 별도로 확인합니다.','show sys mcp-state','save sys config','load sys config verify']
 ];render()
 }
 function invalid(s){entries=[];msg.textContent=s;box.replaceChildren();$('etCount').textContent='';for(const id of ['etVip','etSelf','etPool'])$(id).textContent='—'}
 function render(){
 const block=(label,cmd)=>cmd?`<div class="et-command"><div><b>${label}</b><button class="et-copy">복사</button></div><pre>${esc(cmd.split('\n').map(line=>(shell?'tmsh ':'')+line).join('\n'))}</pre></div>`:'';
 box.innerHTML=entries.map(([g,title,ref,desc,pre,change,verify],i)=>{
 if(filter.selectedIndex&&filter.selectedIndex!==g||!find.value.trim().split(/\s+/).every(q=>norm([title,desc,pre,change,verify,groups[g],ref,'tmsh'].join(' ')).includes(norm(q))))return '';
 const [m,name]=ref.split('/');
 return `<section><div class="et-row"><small>${String(i+1).padStart(2,'0')} / ${groups[g]}</small><span class="${change?'et-warn':'et-ok'}">${change?'구성 작업':'조회 전용'}</span></div><h2>${title}</h2><p>${esc(desc)}</p>${block('확인',pre)}${block('적용',change)}${block('검증',verify)}<a href="https://clouddocs.f5.com/cli/tmsh-reference/${m==='cm'?'v16':'latest'}/modules/${m}/${m}_${name}.html" target="_blank" rel="noopener">F5 TMSH Reference · ${ref} ↗</a></section>`
 }).join('');
 $('etCount').textContent=entries.length?`${shell?'Bash':'TMSH'} · ${box.children.length} / ${entries.length}개 항목`:'';
 if(entries.length&&!box.children.length)box.textContent='검색 결과가 없습니다. 다른 명령어 또는 단계로 검색하세요.'
 }
 box.onclick=async e=>{if(!e.target.matches('.et-copy'))return;const pre=e.target.closest('.et-command').querySelector('pre');try{await navigator.clipboard.writeText(pre.textContent);notify('명령어를 복사했습니다.')}catch{const r=document.createRange();r.selectNodeContents(pre);getSelection().removeAllRanges();getSelection().addRange(r);notify('선택한 명령어를 직접 복사하세요.')}};
 mode.onclick=()=>{shell=!shell;mode.textContent=(shell?'TMSH':'Bash')+' 형식으로 보기';render()};
 find.oninput=filter.onchange=render;
 inputs.forEach(([k])=>$('et_'+k).oninput=()=>invalid('입력값 변경 후 명령어에 반영을 눌러주세요.'));
 $('etApply').onclick=apply;$('etDefaults').onclick=()=>{inputs.forEach(([k,,v])=>$('et_'+k).value=v);find.value='';filter.selectedIndex=0;apply()};apply()
}

// BIG-IP traffic lab: deterministic examples; no network or device access.
function trafficLab(params=''){
 const root=$('page');
 document.title='BIG-IP 트래픽 시뮬레이터 | F5 Solution Hub';
 const defaults={layout:'two',vs:'std',snat:'auto',tls:'off',ha:'pair',gw:'f5',event:'ok',member:'1',owner:'a'};
 const options={
 layout:{one:'One-arm',two:'Two-arm',inline:'Inline L2'},
 vs:{std:'Standard',fast:'Performance L4',ip:'Forwarding (IP)'},
 snat:{none:'None',auto:'Automap',pool:'SNAT Pool'},
 tls:{off:'Offloading',bridge:'Bridging',pass:'Passthrough'},
 ha:{pair:'Active / Standby',single:'Standalone'},
 gw:{f5:'BIG-IP 경유',router:'라우터 경유'},
 event:{ok:'정상',server:'서버 1 장애',fail:'장비 A 장애',recover:'복구'},
 member:{1:'1',2:'2'},owner:{a:'a',b:'b'}};
 let state={...defaults},step=0,ratio=0,playing=false,speed=1,frame=0,last=0,items=[],paths=[],chosen=0,repeat=false;
 const parsed=new URLSearchParams(params);
 for(const k in defaults)if(Object.hasOwn(options[k],parsed.get(k)))state[k]=parsed.get(k);
 const compact=matchMedia('(max-width:740px)');
 let connection=0;
 const el=id=>root.querySelector('#tl-'+id);
 const glyph=(d)=>'<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="'+d+'"/></svg>';
 const ic={play:'M7 4L20 12 7 20Z',stop:'M8 5V19M16 5V19',prev:'M5 5V19M19 5L9 12 19 19Z',next:'M19 5V19M5 5L15 12 5 19Z',reset:'M4 11a8 8 0 1 1 2 7M4 4v7h7',loop:'M3 11V8a3 3 0 0 1 3-3h14l-3-3m3 3-3 3M21 13v3a3 3 0 0 1-3 3H4l3 3m-3-3 3-3',share:'M9 15l6-6M10 7l2-2a5 5 0 0 1 7 7l-2 2M14 17l-2 2a5 5 0 0 1-7-7l2-2',expand:'M3 9V3h6M15 3h6v6M21 15v6h-6M9 21H3v-6',plus:'M12 4v16M4 12h16'};
 const ctl=(key,label,ico=key)=>'<button type="button" data-op="'+key+'" title="'+label+'" aria-label="'+label+'">'+glyph(ic[ico])+'</button>';
 const addrDefaults=layout=>{
 const lan=layout==='two'?'30.30.30.':'20.20.20.';
 return {client:'10.10.10.10',vip:'20.20.20.100',gateway:'20.20.20.1',outside:'20.20.20.254',self:lan+'254',s1:lan+'11',s2:lan+'12',serverGW:lan+(layout==='two'?'1':'1'),nat:lan+'200',mask:'24',insideMask:'24'};
 };
 const labels={client:'Client IP',vip:'VIP',gateway:'BIG-IP 상단 GW',outside:'외부 Self IP',self:'서버 측 Self IP',s1:'WEB 01',s2:'WEB 02',serverGW:'서버 게이트웨이',nat:'SNAT Pool IP',mask:'외부 Prefix',insideMask:'내부 Prefix'};
 const ipOK=s=>/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(s)&&s.split('.').every(n=>+n<256)&&+s.split('.')[0]>0&&+s.split('.')[0]<224&&+s.split('.')[0]!==127;
 const prefix=s=>/^(?:[1-9]|[12]\d|30)$/.test(s);
 const num=s=>s.split('.').reduce((a,x)=>a*256+Number(x),0);
 const net=(s,p)=>Math.floor(num(s)/2**(32-p));
 const same=(a,b,p)=>net(a,p)===net(b,p);
 const base=addrDefaults(state.layout),custom={};
 for(const k of Object.keys(base)){
 const v=parsed.get(k);
 if(v&&(k==='mask'||k==='insideMask'?prefix(v):ipOK(v)))custom[k]=v;
 }
 let ipSet={},dirty=false;
 function addresses(){
 const a={...addrDefaults(state.layout),...custom};
 if(state.layout!=='two'){a.outside=a.self;a.insideMask=a.mask}
 a.serverGW=state.layout==='inline'?a.gateway:state.gw==='f5'?a.self:a.serverGW;
 return a
 }
 const field=(key,name,value,placeholder='')=>`<label>${name}<input id="tl-${key}" data-local="${key}" maxlength="63" spellcheck="false" autocomplete="off" value="${value}" placeholder="${placeholder}"></label>`;
 const cfgDefaults={name:'lab_web',ext:'external',internal:'internal',group:'bridge_web',clientssl:'',serverssl:''};
 const configFields=[['name','객체 접두사'],['ext','수신 VLAN'],['internal','서버 VLAN'],['group','기존 VLAN Group'],['clientssl','기존 Client SSL 프로파일','예: web_clientssl'],['serverssl','기존 Server SSL 프로파일','예: web_serverssl']];
 function editor(){
 return `<details id="tl-editor"><summary>IP · 게이트웨이 편집 <span id="tl-summary"></span></summary>
 <div class="tl-ipgrid">${Object.entries(labels).map(([k,label])=>field(k,label,'')).join('')}</div>
 <p id="tl-iphelp"></p><div class="tl-flex"><button data-op="apply">주소 적용</button><button data-op="examples">예시 주소 복원</button><label><input type="checkbox" id="tl-include"> 복사 링크에 입력한 IP 포함</label></div>
 <p id="tl-iperror" role="status"></p></details>`
 }
 function configPane(){
 return `<section class="tl-configbox" id="tl-configbox"><div class="tl-flex"><h2>BIG-IP TMSH 구성</h2><small>TMOS 17.x · /Common · Bash</small></div>
 <p>기존 VLAN과 LTM 환경을 사용합니다. 서버와 클라이언트의 IP 설정, HA 페어링, 인증서 등록은 별도 작업입니다. 테스트용 Client IP 한 대만 허용하는 TCP 443 VS를 생성합니다.</p>
 <div class="tl-ipgrid">${configFields.map(([k,t,h])=>field(k,t,cfgDefaults[k],h)).join('')}</div>
 <div class="tl-flex tl-flags"><label><input type="checkbox" id="tl-createSelf"> 신규 Self IP 생성</label><label><input type="checkbox" id="tl-route"> 클라이언트 /32 경로 추가</label></div>
 <div id="tl-message" role="status"></div><div class="tl-flex tl-tabs">${['사전 확인','구성 생성','활성화 · 검증','저장','신규 객체 제거'].map((t,i)=>'<button data-tab="'+i+'">'+t+'</button>').join('')}</div>
 <div id="tl-cmdnote"></div><pre id="tl-code" tabindex="0"></pre><div class="tl-flex"><button data-op="copy">현재 명령 복사</button><button data-op="download">현재 단계 .txt</button><span id="tl-copied" role="status"></span></div>
 <p>구성 생성 즉시 Self IP·경로·가상 주소의 ARP 동작이 달라질 수 있습니다. 기존 객체·IP 충돌 여부, 콘솔 접근, UCS 백업을 먼저 확인하세요. 단계별로 검토한 뒤 한 줄씩 실행하세요. 장비로 자동 전송하지 않습니다.</p>
 <a href="https://clouddocs.f5.com/cli/tmsh-reference/latest/modules/ltm/ltm_virtual.html" target="_blank" rel="noopener">F5 Virtual Server 참조 ↗</a> · <a href="https://clouddocs.f5.com/cli/tmsh-reference/latest/modules/net/net_self.html" target="_blank" rel="noopener">Self IP 참조 ↗</a></section>`
 }
 let tab=1;
 function addressErrors(a){
 const two=state.layout==='two',ip=state.vs==='ip';
 const ext=['gateway',...(two?['outside']:[]),...(!ip?['vip']:[])],inside=['self','s1',...(!ip?['s2']:[]),...(state.snat==='pool'?['nat']:[])];
 const active=['client',...ext,...inside];
 const issues=[];
 if(!prefix(a.mask)||!prefix(a.insideMask))return ['Prefix는 1~30 사이의 정수입니다.'];
 for(const k of [...active,'serverGW'])if(!ipOK(a[k]))issues.push(labels[k]+' IPv4 형식 오류');
 if(issues.length)return issues;
 if(new Set(active.map(k=>a[k])).size!==active.length)issues.push('Client, VIP, Self IP, 서버, 상단 GW, SNAT 주소가 서로 중복됩니다.');
 if(a.serverGW!==a.self&&active.some(k=>a[k]===a.serverGW&&k!=='gateway'))issues.push('서버 게이트웨이가 다른 장비와 중복됩니다.');
 for(const [keys,anchor,p] of [[ext,a.outside,a.mask],[[...inside,'serverGW'],a.self,a.insideMask]]){
 for(const k of keys){
 const size=2**(32-p),offset=num(a[k])%size;
 if(offset===0||offset===size-1)issues.push(labels[k]+'에 네트워크·브로드캐스트 주소를 사용할 수 없습니다.');
 if(!same(a[k],anchor,p))issues.push(labels[k]+'가 '+anchor+'/'+p+'와 다른 네트워크입니다.');
 }}
 if(two&&same(a.outside,a.self,Math.min(+a.mask,+a.insideMask)))issues.push('Two-arm은 외부와 내부 서브넷을 분리하세요.');
 if(same(a.client,a.outside,a.mask)||same(a.client,a.self,a.insideMask))issues.push('이 라우터 경유 실습은 원격 클라이언트 대역을 사용합니다.');
 return issues
 }
 function syncAddress(){
 ipSet=addresses();
 const two=state.layout==='two',ip=state.vs==='ip';
 delete el('serverGW').dataset.follow;
 for(const k in labels){
 const input=el(k);input.value=ipSet[k];input.disabled=k==='serverGW'&&state.layout==='inline';
 input.parentElement.hidden=(!two&&['outside','insideMask'].includes(k))||(ip&&['vip','s2'].includes(k))||(k==='nat'&&state.snat!=='pool');
 }
 el('iphelp').textContent=(state.ha==='pair'?'HA에서는 서비스용 Floating Self IP를 입력하세요. ':'')+(state.layout==='inline'?'Inline은 동일 대역의 상단 GW까지 브리지 경유를 가정합니다.':'서버 GW가 서버 측 Self IP와 같으면 BIG-IP 경유입니다. SNAT 사용 시에는 변환 주소로 직접 응답합니다.')+' 구성 변경 시 수정한 주소를 유지합니다.';
 el('summary').textContent=ipSet.client+' → '+(ip?ipSet.s1:ipSet.vip)+' : 443';
 el('iperror').textContent=addressErrors(ipSet).join(' ');
 if(el('iperror').textContent)el('editor').open=true;
 dirty=false
 }
 function commitAddresses(){
 const a={...ipSet};
 for(const k in labels)if(!el(k).parentElement.hidden)a[k]=el(k).value.trim();
 if(state.layout!=='two'){a.outside=a.self;a.insideMask=a.mask}
 if(state.layout==='inline')a.serverGW=a.gateway;
 const problems=addressErrors(a);
 if(problems.length){el('iperror').textContent=problems.join(' ');return false}
 const orig=addrDefaults(state.layout);
 for(const k in labels)if(!el(k).parentElement.hidden&&k!=='serverGW'){
 if(a[k]!==orig[k])custom[k]=a[k];else delete custom[k]
 }
 if(state.layout!=='inline'){
 if(a.serverGW===a.self||a.serverGW===ipSet.self&&a.self!==ipSet.self&&state.gw==='f5')state.gw='f5';
 else{state.gw='router';custom.serverGW=a.serverGW}
 }
 dirty=false;chosen=-1;render(false);return true
 }
 function updateConfig(){
 const a=ipSet,two=state.layout==='two',inline=state.layout==='inline',ip=state.vs==='ip',ha=state.ha==='pair',client=state.tls!=='pass',server=state.tls==='bridge',poolNat=state.snat==='pool';
 const needed=['name','ext',...(two||inline?['internal']:[]),...(inline?['group']:[]),...(client?['clientssl']:[]),...(server?['serverssl']:[])];
 const v={},errors=dirty?['편집 중인 IP를 먼저 적용하세요.']:addressErrors(a);
 for(const [k,label] of configFields){
 const input=el(k);input.parentElement.hidden=!needed.includes(k);v[k]=input.value.trim();
 if(needed.includes(k)&&!/^[a-zA-Z][a-zA-Z0-9_-]{0,47}$/.test(v[k]))errors.push(label+' 이름을 입력하세요. 영문으로 시작하는 /Common 내 단순 이름만 허용합니다.');
 }
 if((two||inline)&&v.ext===v.internal)errors.push('수신 VLAN과 서버 VLAN을 구분하세요.');
 if(inline&&[v.ext,v.internal].includes(v.group))errors.push('VLAN Group 이름을 구분하세요.');
 if(client&&server&&v.clientssl===v.serverssl)errors.push('Client SSL과 Server SSL 이름을 구분하세요.');
 const preview=tab===1&&errors.length>0&&errors.every(x=>x.includes('SSL 프로파일 이름'))&&!v.clientssl.match(/[^a-zA-Z0-9_-]/)&&!v.serverssl.match(/[^a-zA-Z0-9_-]/);
 if(!v.clientssl)v.clientssl='REPLACE_CLIENT_SSL';
 if(!v.serverssl)v.serverssl='REPLACE_SERVER_SSL';
 const useSelf=el('createSelf').checked,route=el('route').checked;
 const prefix='/Common/'+v.name,vs=prefix+'_vs443',pl=prefix+'_pool',sn=prefix+'_snat',tg=ha?'/Common/traffic-group-1':'/Common/traffic-group-local-only';
 const dest=ip?a.s1:a.vip,port=state.tls==='off'?80:443;
 const pre=['show sys version','list sys provision','show cm failover-status','show cm sync-status','list net vlan','list net self','list net route','list ltm virtual-address one-line','list ltm virtual one-line','list ltm pool one-line','list ltm node one-line'];
 if(inline)pre.push('list net vlan-group');
 if(poolNat)pre.push('list ltm snatpool','list ltm snat-translation');
 if(client)pre.push('list ltm profile client-ssl one-line');
 if(server)pre.push('list ltm profile server-ssl one-line');
 const create=[],undo=[],verify=['list ltm virtual '+vs,'list ltm virtual-address /Common/'+dest,'show ltm virtual '+vs,'show net route','show net arp'];
 const make=(object,args)=>{create.push('create '+object+' '+args);undo.unshift('delete '+object)};
 if(useSelf){
 const self=(suffix,addr,len,vlan)=>make('net self '+prefix+suffix,'address '+addr+'/'+len+' vlan /Common/'+vlan+' allow-service none traffic-group '+tg);
 if(two)self('_external',a.outside,a.mask,v.ext);
 self('_self',a.self,a.insideMask,two?v.internal:inline?v.group:v.ext)
 }
 if(route)make('net route '+prefix+'_client','network '+a.client+'/32 gw '+a.gateway);
 if(poolNat)make('ltm snatpool '+sn,'members add { '+a.nat+' }');
 if(!ip){
 make('ltm pool '+pl,'monitor /Common/tcp load-balancing-mode round-robin members add { '+a.s1+':'+port+' '+a.s2+':'+port+' }');
 verify.push('show ltm pool '+pl+' members')
 }
 const nat=poolNat?'type snat pool '+sn:state.snat==='auto'?'type automap':'type none';
 const profiles=state.vs==='std'?['/Common/tcp',...(client?['/Common/http','/Common/'+v.clientssl+' { context clientside }']:[]),...(server?['/Common/'+v.serverssl+' { context serverside }']:[])].join(' '):'/Common/fastL4';
 create.push('create ltm virtual-address /Common/'+dest+' address '+dest+' arp '+(ip?'disabled':'enabled')+(ha?' traffic-group '+tg:''));
 const common='disabled destination /Common/'+dest+':443 mask 255.255.255.255 source '+a.client+'/32 ip-protocol tcp';
 make('ltm virtual '+vs,common+(ip?' ip-forward':' pool '+pl+' translate-address enabled translate-port enabled')+' profiles add { '+profiles+' } source-address-translation { '+nat+' } vlans add { /Common/'+v.ext+' } vlans-enabled');
 const activation=['modify ltm virtual '+vs+' enabled',...verify];
 const rollback=['modify ltm virtual '+vs+' disabled',...undo];
 const asym=state.snat==='none'&&state.gw==='router'&&!inline&&!ip;
 const guidance=[
 '현재 객체와 충돌, 장비 역할, 라우팅, 기존 VLAN 및 프로파일을 확인하세요. 기존 VIP 또는 서버의 Virtual Address가 있으면 생성 명령을 실행하지 마세요.',
 '신규 객체 전용입니다. VS는 disabled로 생성합니다. Virtual Address는 생성 즉시 영향을 줄 수 있습니다. 구성 후 list ltm virtual로 적용 범위를 확인하세요.',
 '첫 줄에서 VS가 활성화됩니다. VLAN, source /32, 목적지, NAT, TLS 프로파일과 서버 반환 경로가 맞을 때만 실행하세요. 클라이언트에서 HTTPS 접속 후 통계를 확인하세요.',
 '현재 장비의 다른 미저장 변경도 함께 저장됩니다. 테스트 성공 후에만 저장하고 HA 동기화 방향은 별도로 확인하세요.',
 '이번에 생성한 전용 객체만 대상으로 합니다. 정상 서비스 사용 중에는 실행하지 마세요. 자동 생성된 노드, Virtual Address, SNAT Translation의 잔존 여부와 의존성을 별도 확인하세요.'
 ];
 const advice=[
 '기존 '+(inline?'VLAN Group과 양쪽 VLAN':'데이터 VLAN')+' 필요 · '+(useSelf?'신규 Self IP':'입력한 Self IP 기구성')+' · '+(route?'클라이언트 호스트 경로 생성':'기존 라우팅 사용'),
 ha?'DSC와 장비별 Non-floating Self IP가 구성되어 있어야 합니다. traffic-group-1과 Floating Self IP 소유권을 확인하세요.':'Standalone 기준입니다.',
 inline?'Inline은 이미 구성한 L2 브리지와 수신 VLAN 기준입니다. 브리지 루프와 ARP 전달 정책을 점검하세요.':'',
 ip?'Forwarding (IP)는 풀과 VIP 없이 WEB 01로 라우팅합니다. 실제 서버 IP에 대한 ARP 광고를 금지하고, 해당 TMOS 버전의 목적지·VLAN 적용 결과를 반드시 확인하세요.':'TCP 모니터는 서비스 콘텐츠를 검증하지 않습니다. 기존 노드 및 모니터 이름을 확인하세요.',
 state.snat==='auto'?'Automap은 장비가 출발지 주소를 선택합니다. 실제 선택은 라우팅과 Self IP 구성에 따라 다를 수 있습니다.':'',
 server?'Server SSL 프로파일의 서버 인증서 신뢰 및 SNI 정책을 확인하세요.':'',
 state.event!=='ok'?'선택한 장애는 화면에서만 재현합니다. 장애나 강제 절체 명령을 생성하지 않습니다.':'',
 asym?'비대칭 반환 상태입니다. 서버 경로를 변경하거나 SNAT를 적용한 뒤 활성화하세요.':''
 ].filter(Boolean);
 const blocked=tab!==0&&(errors.length>0||asym&&[2,3].includes(tab));
 el('message').textContent=errors.join(' ')||advice.join(' ');
 el('message').className=errors.length||asym?'tl-alert':'';
 el('cmdnote').textContent=guidance[tab];
 el('code').textContent=preview?create.map(x=>'# 미리보기  tmsh '+x).join('\n'):blocked?'입력값과 반환 경로를 확인하세요.':[pre,create,activation,['save sys config','load sys config verify'],rollback][tab].map(x=>'tmsh '+x).join('\n');
 el('copied').textContent='';
 lab.querySelectorAll('[data-tab]').forEach(b=>b.setAttribute('aria-pressed',String(+b.dataset.tab===tab)));
 lab.querySelectorAll('[data-op="copy"],[data-op="download"]').forEach(b=>b.disabled=!!blocked);
 }
 const choices=(k,title)=>'<label>'+title+'<select id="tl-'+k+'" data-set="'+k+'">'+Object.entries(options[k]).map(([v,n])=>'<option value="'+v+'">'+n+'</option>').join('')+'</select></label>';
 const segments=(k)=>Object.entries(options[k]).map(([v,n])=>'<button data-option="'+k+'" data-value="'+v+'">'+n+'</button>').join('');
 root.innerHTML=`<article id="traffic-lab">
 <div class="tl-title"><div><small>BIG-IP LTM　 /　 INTERACTIVE LAB</small><h1>트래픽 시뮬레이터</h1></div>
 <div class="tl-flex"><button data-op="ssl">SSL Decryption Lab</button><button data-op="edit">IP 설정</button><button data-op="tmsh">TMSH 보기</button><button data-op="reset">${glyph(ic.reset)}초기화</button><button data-op="share">${glyph(ic.share)}구성 링크 복사</button></div></div>
 <div class="tl-presets"><b>실습 선택</b>${['HTTPS 부하 분산','비대칭 라우팅','TLS 재암호화','HA 절체','목적지 유지'].map((n,i)=>'<button data-preset="'+i+'">'+n+'</button>').join('')}</div>
 ${editor()}<div class="tl-grid"><aside><h2>환경 설정</h2><div class="tl-config"><div class="tl-wide"><b>네트워크 구성</b><div class="tl-options">${segments('layout')}</div></div>
 ${choices('vs','Virtual Server')}${choices('snat','Source NAT')}${choices('tls','TLS 처리')}${choices('gw','서버의 클라이언트 반환 경로')}${choices('ha','고가용성 (HA)')}</div>
 <p id="tl-hint"></p></aside>
 <div class="tl-stage"><div class="tl-events"><h2>패킷 흐름</h2><small class="tl-tip">장비를 선택해 세부 정보 확인</small><div class="tl-options">${segments('event')}</div>${ctl('expand','화면 확대','expand')}</div>
 <div class="tl-scene"><div id="tl-hud"></div><div class="tl-map" id="tl-map"></div><div id="tl-inspect" hidden></div><div class="tl-key"><span>요청</span><span>응답</span><span>장애·우회</span><span>대기 경로</span></div></div>
 <div class="tl-controls">${ctl('prev','이전 단계')}${ctl('play','재생')}${ctl('next','다음 단계')}<input type="range" min="0" max="1000" value="0" id="tl-progress" aria-label="패킷 진행 위치"><b id="tl-count"></b><button data-op="speed" title="재생 속도">1×</button>${ctl('loop','반복 재생')}<button data-op="new">${glyph(ic.plus)}새 연결</button></div>
 <div id="tl-story"></div></div></div>
 <div id="tl-result"></div>
 <section class="tl-trace"><div class="tl-flex"><h2>구간별 패킷 추적</h2><span>행을 선택하면 해당 구간으로 이동합니다.</span></div><div class="tl-over"><table><thead><tr><th>단계</th><th>통신 구간</th><th>출발지 IP : Port</th><th>목적지 IP : Port</th><th>전송</th><th>처리</th></tr></thead><tbody id="tl-table"></tbody></table></div></section>
 ${configPane()}<details><summary>구성 해설 및 실습 조건</summary><div id="tl-notes"></div></details>
 <details><summary>BIG-IP에서 확인할 명령어와 참고 문서</summary><pre>tmsh show ltm virtual
tmsh show ltm pool members
tmsh show sys connection
tmsh show cm failover-status
tmsh show cm sync-status
tmsh show net route</pre><p>실장비에서는 대상 VS와 Pool 이름을 지정해 확인하세요. 연결 수가 많은 장비에서는 전체 연결 조회 대신 필터를 사용하세요.</p>
 <a href="#tmsh">TMSH 명령어 사전</a> · <a target="_blank" rel="noopener" href="https://techdocs.f5.com/en-us/bigip-14-1-0/big-ip-tmos-routing-administration-14-1-0/self-ip-addresses/self-ip-addresses-for-snats.html">F5 SNAT ↗</a> · <a target="_blank" rel="noopener" href="https://techdocs.f5.com/en-us/bigip-21-0-0/big-ip-local-traffic-management-profiles-reference/about-ssl-profiles.html">F5 SSL Profiles ↗</a></details>
 </article>`;
 const lab=$('traffic-lab');
 const colors=["#1864e5","#008774","#d83b43"];
 const defs='';
 const drawings={
 client:'M-17 -12H17V9H-17Z M0 9V15 M-10 15H10 M-10 -5L-6 -1 -10 3 M-1 3H7',
 router:'M-18 0H18 M12 -6L18 0 12 6 M-12 -6L-18 0 -12 6 M0 -17V17 M-5 -12L0 -17 5 -12 M-5 12L0 17 5 12',
 switch:'M-21 -10H21V10H-21Z M-14 -3V3 M-7 -3V3 M0 -3V3 M7 -3V3 M14 -3V3',
 server:'M-16 -15H16V-2H-16Z M-16 2H16V15H-16Z M-10 -9H-8 M-10 8H-8 M1 -9H10 M1 8H10',
 adc:'M-18 0H-6L4 -12H18 M-6 0L4 12H18 M12 -17L18 -12 12 -7 M12 7L18 12 12 17'
 };
 function compute(){
 const {layout,vs,snat,tls,ha,gw,event,owner,member}=state;
 const one=layout==='one',inline=layout==='inline',ip=vs==='ip',pair=ha==='pair',fault=event==='fail',dead=fault&&!pair,down=event==='server',failover=fault&&pair;
 const adc=pair&&(fault||owner==='b')?'b':'a';
 const id=ip?'1':down?'2':member,server='s'+id;
 const client=ipSet.client,vip=ipSet.vip,dest=ipSet['s'+id];
 const src=snat==='auto'?ipSet.self:snat==='pool'?ipSet.nat:client;
 const front=ip?dest:vip,cp=String(52104+connection),sp=snat==='none'?cp:String(61001+connection),port=tls==='off'?'80':'443';
 const bypass=snat==='none'&&gw==='router'&&!inline,asym=bypass&&!ip;
 const end=ip&&down,svc=ip?'대상 IP':'VIP';
 const mobile=compact.matches;
 const points=mobile?(one?{c:[83,54],r:[300,54],x:[245,246],a:[85,pair?215:295],b:[85,394],s1:[407,215],s2:[407,394]}:{c:[87,55],r:[315,55],a:[pair?116:245,224],b:[375,224],x:[244,365],s1:[105,527],s2:[385,527]}):one?{c:[78,261],r:[257,261],x:[500,261],a:[pair?372:500,83],b:[628,83],s1:[886,90],s2:[886,262]}:{c:[78,183],r:[239,183],a:[462,pair?92:183],b:[462,265],x:[684,183],s1:[886,92],s2:[886,265]};
 const line=(u,v)=>{const [a,b]=points[u],[x,y]=points[v];
 if(b===y||a===x)return ' L'+x+' '+y;
 const midX=(a+x)/2,midY=(b+y)/2;
 const vertical=mobile?!(one&&u!=='r'&&v!=='r'):one&&[u,v].includes('x')&&[u,v].some(k=>k==='a'||k==='b');
 if(vertical)return ' V'+midY+' H'+x+' V'+y;
 return ' H'+midX+' V'+y+' H'+x};
 const path=seq=>'M'+points[seq[0]].join(' ')+seq.slice(1).map((v,i)=>line(seq[i],v)).join('');
 const input=one?['c','r','x',adc]:['c','r',adc],output=[adc,'x',server];
 const back=one?path([server,'x','r','c']):mobile?path([server,'x'])+' H14 V142 H315 V55 H87':path([server,'x'])+' H612 V371 H332 V183 H78';
 const ci=client+':'+cp,vi=front+':443',si=src+':'+sp,di=dest+':'+port;
 const unit='BIG-IP '+adc.toUpperCase(),target='WEB 0'+id,proto=tls==='off'?'HTTP':'TLS',translate=snat==='none'?'출발지 유지':snat==='auto'?'Automap':'SNAT Pool';
 const tlsText={off:'Client SSL로 TLS를 종료하고 서버에 HTTP로 보냅니다.',bridge:'Client SSL로 복호화한 뒤 Server SSL로 별도 TLS 연결을 만듭니다.',pass:'TLS는 서버에서 종료합니다. BIG-IP는 암호화된 데이터를 전달합니다.'}[tls];
 const rows=[];
 function add(d,c,from,to,source,destination,type,op,title,body){rows.push({d,c,from,to,source,destination,type,op,title,body})}
 if(failover)add(path(['a','b']),0,'장비 A','장비 B','—','—','HA','소유권 이전','대기 장비 B가 서비스를 인계합니다.','장애 감지 후 트래픽 그룹을 B가 인계한 상황입니다. 이후 단계는 신규 연결이며 기존 연결의 연속성을 가정하지 않습니다.');
 if(event==='recover'&&pair&&adc==='b')add(path(['b','a']),1,'장비 B','장비 A','—','—','HA','대기 복귀','A가 Standby로 복귀합니다.','자동 원복이 꺼져 있어 B가 계속 처리합니다. 정상 버튼으로 초기 배치를 재현할 수 있습니다.');
 add(path(input),dead?2:0,'Client',unit,ci,vi,'TLS',dead?'중단':ip?'경로 조회':vs==='std'?'TCP 종단':'FastL4',dead?'활성 장비가 없습니다.':ip?'실제 서버 주소로 요청합니다.':'클라이언트가 VIP로 접속합니다.',dead?'Standalone 구성은 인계할 장비가 없습니다. 복구를 눌러 새 연결을 확인하세요.':ip?'Forwarding (IP)는 풀을 선택하지 않고 라우팅 테이블에 따라 원래 목적지로 전달합니다.':vs==='std'?'Standard는 클라이언트 TCP 연결을 종료하고 서버 측 TCP 연결을 별도로 처리합니다.':'Performance L4는 FastL4 프로파일로 전달합니다. 이 실습에서는 TLS를 종료하지 않습니다.');
 if(!dead){
 add(path(output),end?2:0,unit,target,si,di,proto,end?'응답 없음':ip?translate:'DNAT · '+translate,end?'대상 서버가 응답하지 않습니다.':ip?'목적지 IP와 포트를 유지합니다.':down?'장애 멤버를 제외하고 WEB 02를 선택합니다.':target+'로 요청을 전달합니다.',(end?'Forwarding (IP)에는 대체할 풀 멤버가 없습니다. ':ip?'':('목적지를 '+di+'로 변환합니다. '))+(snat==='none'?'서버에는 원본 IP가 보입니다. ':'출발지는 '+src+'입니다. ')+tlsText);
 if(!end){
 if(bypass)add(back,asym?2:1,target,'Client',di,ci,proto,asym?'응답 불일치':'직접 반환',asym?'응답이 BIG-IP를 우회합니다.':'응답이 라우터를 거쳐 직접 돌아옵니다.',asym?'클라이언트는 VIP:443의 응답을 기다리지만 실제 서버 주소에서 응답이 옵니다. SNAT를 적용하거나 반환 경로를 BIG-IP로 변경하세요.':'목적지 변환이 없어 주소는 일치합니다. 역방향을 관측하지 못하는 상태 기반 장비와 경로 정책은 별도 확인이 필요합니다.');
 else{
 add(path([...output].reverse()),1,target,unit,di,si,proto,snat==='none'?'경로 반환':'역방향 매핑','서버 응답이 '+unit+'로 돌아옵니다.',snat!=='none'?'서버가 변환된 출발지 주소로 응답합니다. BIG-IP는 연결 테이블을 이용해 클라이언트를 찾습니다.':inline?'서버와 라우터 사이의 L2 브리지 경로를 반드시 통과합니다.':'서버의 클라이언트 대역 경로가 BIG-IP를 가리킵니다.');
 add(path([...input].reverse()),1,unit,'Client',vi,ci,'TLS',ip?'원주소 전달':'VIP 응답','클라이언트가 요청한 주소에서 응답합니다.',ip?'서버의 실제 IP와 443 포트가 유지됩니다.':(tls==='pass'?'암호화된 응답을 그대로 전달합니다.':'클라이언트 측 TLS 연결로 응답을 암호화합니다.')+' 클라이언트가 보는 출발지는 '+vi+'입니다.');
 }
 }}
 const bad=dead||end||asym;
 const summary=dead?'장비 장애로 서비스 중단':end?'대상 서버 응답 없음':asym?'비대칭 반환으로 연결 실패':bypass?'직접 반환 · 경로 확인 필요':failover?'장비 B로 절체 · 신규 연결 성공':event==='recover'?'복구 후 신규 연결 성공':down?'WEB 02로 분산 성공':'정상 왕복';
 return {mobile,one,ip,inline,pair,dead,down,fault,adc,server,front,src,svc,bypass,asym,bad,summary,rows,points,path,tlsText};
 }
 function diagram(m){
 const {mobile,one,ip,inline,pair,adc,down,fault,server,front,svc,points,path,bypass}=m;
 const nodes=[];
 const connect=(u,v)=>'<path d="'+path([u,v])+'" class="tl-wire"/>';
 function node(key,kind,title,addr,badge='',off=false,dim=false){
 const [x,y]=points[key],active=kind==='adc'&&!off&&!dim,ink=off?'#ba3042':dim?'#697e98':active?'#fff':'#123f70';
 const color=off?'#bd3049':dim?'#56667b':'#00775f',fill=active?'#13365c':off?'#fff0f2':'#fff';
 const width=kind==='adc'?158:144;
 const icon=kind==='router'?'<circle r="25"/>':'<rect x="-32" y="-23" width="64" height="46" rx="9"/>';
 const small=addr.length>16?12:14;
 const status=badge?`<g transform="translate(0 -43)"><circle cx="-32" r="3.5" fill="${color}"/><text x="6" y="4.2" font-size="12" fill="${color}" font-weight="750">${badge}</text></g>`:'';
 nodes.push(`<g class="tl-device" data-node="${key}" role="button" aria-label="${title} 상세 정보" tabindex="0" transform="translate(${x} ${y})" text-anchor="middle">
 <rect x="-${width/2}" y="-${badge?57:33}" width="${width}" height="${badge?129:105}" rx="10" fill="transparent" class="tl-hit"/>
 <rect x="-${width/2}" y="26" width="${width}" height="46" rx="6" fill="#fbfcfe"/>
 ${badge?'<rect x="-61" y="-55" width="122" height="26" rx="7" fill="#fbfcfe"/>':''}
 ${status}<g fill="${fill}" stroke="${active?'#13365c':ink}" stroke-width="2">${icon}</g>
 <path d="${drawings[kind]}" stroke="${ink}" stroke-width="2.4" fill="none" stroke-linejoin="round" stroke-linecap="round"/>
 <text y="45" font-size="16.5" font-weight="750" fill="#132e4b">${title}</text>
 <text y="64" style="font:550 ${small}px Consolas,monospace" fill="#365475">${addr}</text></g>`);
 }
 node('c','client','Client',ipSet.client);
 node('r','router','Gateway',ipSet.gateway);
 node('x','switch',one?'공용 VLAN':inline?'L2 Bridge':'서버 VLAN','GW '+ipSet.serverGW);
 for(const k of pair?['a','b']:['a']){
 const failed=k==='a'&&fault;
 node(k,'adc','BIG-IP '+k.toUpperCase(),k===adc&&!failed?(ip?'Forwarding IP':'VIP '+front):failed?'OFFLINE':'HA PEER',failed?'DOWN':k===adc?'ACTIVE':'STANDBY',failed,k!==adc);
 }
 for(const k of ['s1','s2']){
 const failed=down&&k==='s1',active=k===server&&!m.dead;
 node(k,'server','WEB 0'+k[1],ipSet[k],failed?'DOWN':ip&&k==='s2'?'미사용':active?'선택됨':'UP',failed,!active);
 }
 let links=connect('c','r')+connect('x','s1')+connect('x','s2')+(one?connect('r','x'):'');
 for(const k of pair?['a','b']:['a'])links+=connect(k,'x')+(one?'':connect('r',k));
 
 if(pair)links+='<path d="'+(mobile&&!one||!mobile&&one?path(['a','b']):mobile?'M85 282V330':'M462 156V201')+'" stroke="#91a8c4" stroke-width="2" stroke-dasharray="4 5"/>';
 const zones=mobile?(one?[[6,142,157,327]]:[[30,150,430,149]]):one?[[315,21,372,137,'']]:[[347,17,230,330,'']];
 el('map').innerHTML=`<svg viewBox="${mobile?(one?'0 0 490 498':'0 0 490 615'):'0 0 968 394'}" role="group" aria-label="${options.layout[state.layout]} · ${m.summary} 네트워크 경로">${defs}
 ${zones.map(([x,y,w,h])=>`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="18" fill="#eef4fb" stroke="#abc1da" stroke-dasharray="5 5"/>`).join('')}
 <g fill="none">${links}</g>
 <g fill="none" stroke-linecap="round">${m.rows.map(r=>`<path class="tl-route" d="${r.d}" stroke="${colors[r.c]}" stroke-width="3.6"/>`).join('')}<path id="tl-tail" stroke-width="6"/></g>
 <g id="tl-direction"></g>${nodes.join('')}
 <g id="tl-moving" pointer-events="none"><circle r="16" opacity=".19"/><circle r="9.5" stroke="white" stroke-width="3"/><path d="M-2 -4L3 0L-2 4" stroke="#fff" stroke-width="2.3" fill="none"/></g></svg>`;
 el('inspect').hidden=true;
 paths=Array.from(el('map').querySelectorAll('.tl-route'));
 }
 function paint(){
 const r=items[step],p=paths[step];if(!p)return;
 const len=p.getTotalLength(),dist=(.065+ratio*.87)*len,pt=p.getPointAtLength(dist),a=p.getPointAtLength(Math.max(0,dist-1)),b=p.getPointAtLength(Math.min(len,dist+1));
 el('moving').setAttribute('transform','translate('+pt.x+' '+pt.y+') rotate('+Math.atan2(b.y-a.y,b.x-a.x)*180/Math.PI+')');
 el('tail').setAttribute('stroke-dasharray',Math.min(dist,42)+' '+(len+1));
 el('tail').setAttribute('stroke-dashoffset',-Math.max(0,dist-42));
 el('progress').value=Math.round(1000*(step+ratio)/items.length);
 }
 function focusStep(){
 const r=items[step],color=colors[r.c];
 paths.forEach((p,i)=>{p.style.opacity=i===step?1:.13});
 const tail=el('tail');tail.setAttribute('d',r.d);tail.setAttribute('stroke',color);
 el('moving').setAttribute('fill',color);
 const activePath=paths[step],len=activePath.getTotalLength();
 el('direction').innerHTML=[.21,.78].map(t=>{
   const a=activePath.getPointAtLength(len*t),b=activePath.getPointAtLength(len*t+1);
   return '<path transform="translate('+a.x+' '+a.y+') rotate('+Math.atan2(b.y-a.y,b.x-a.x)*180/Math.PI+')" d="M-7 -6 L6 0 -7 6 -4 0Z" fill="'+color+'" stroke="white" stroke-width="1.1"/>';
 }).join('');
 el('hud').innerHTML='<span>'+options.layout[state.layout]+' <i>/</i> '+options.vs[state.vs]+' <i>/</i> Self '+ipSet.self+'</span><b style="color:'+color+'">'+r.from+' → '+r.to+'　·　'+r.type+'</b>';
 
 el('story').style.setProperty('--flow',color);
 el('story').innerHTML=`<div><b>STEP 0${step+1}</b>　<strong>${r.title}</strong></div><p>${r.body}</p><code>${r.source==='—'?r.from+' → '+r.to:r.source+'　→　'+r.destination}　·　${r.type}</code>`;
 el('count').textContent=(step+1)+' / '+items.length;
 el('table').querySelectorAll('tr').forEach((tr,i)=>tr.setAttribute('aria-current',i===step?'step':'false'));
 paint();
 }
 function play(on){
 playing=on;cancelAnimationFrame(frame);last=0;
 const button=lab.querySelector('[data-op="play"]');
 button.innerHTML=glyph(on?ic.stop:ic.play);button.title=on?'일시정지':'재생';button.setAttribute('aria-label',button.title);
 if(on)frame=requestAnimationFrame(tick)
 }
 function tick(now){
 if(!lab.isConnected||!playing)return;
 const elapsed=last?Math.min(now-last,100):0;last=now;
 ratio+=elapsed*speed/3150;
 if(ratio>=1){
 if(step===items.length-1&&!repeat){ratio=1;paint();play(false);return}
 step=(step+1)%items.length;ratio=0;focusStep()
 }else paint();
 frame=requestAnimationFrame(tick)
 }
 function seek(n,r=0){play(false);step=Math.max(0,Math.min(items.length-1,n));ratio=r;focusStep()}
 function render(start=false){
 if(state.vs!=='std')state.tls='pass';
 if(state.ha==='single')state.owner='a';
 if(state.event==='fail'&&state.ha==='pair')state.owner='b';
 if(state.event==='ok')state.owner='a';
 if(state.vs==='ip')state.member='1';
 syncAddress();updateConfig();
 const m=compute();items=m.rows;
 step=0;ratio=0;
 lab.querySelectorAll('[data-set]').forEach(s=>{s.value=state[s.dataset.set]});
 el('tls').disabled=state.vs!=='std';
 el('gw').disabled=m.inline;
 if(m.inline)el('gw').value='router';
 lab.querySelectorAll('[data-option]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.value===state[b.dataset.option])));
 lab.querySelectorAll('[data-preset]').forEach(b=>b.setAttribute('aria-pressed',String(+b.dataset.preset===chosen)));
 el('hint').textContent=(state.vs!=='std'?'이 VS는 TLS를 종료하지 않습니다. ':'')+(m.inline?'서버와 라우터 사이의 L2 브리지로 반환 경로를 고정합니다.':state.snat==='none'?'서버의 반환 경로를 바꿔 응답이 VIP로 돌아오는지 확인하세요.':'SNAT로 응답이 BIG-IP에 돌아옵니다. None을 선택하면 반환 경로를 바꿀 수 있습니다.');
 const invalid=addressErrors(ipSet).length>0;
 lab.classList.toggle('tl-invalid',invalid);
 if(invalid){play(false);return}
 diagram(m);
 el('result').className=m.bad?'tl-error':m.bypass?'tl-check':'';
 el('result').innerHTML=`<div><small>예상 결과</small><strong>${m.summary}</strong></div><div><small>처리 장비</small><strong>${m.dead?'없음':'BIG-IP '+m.adc.toUpperCase()}</strong></div><div><small>${m.ip?'라우팅 대상':'선택 멤버'}</small><strong>${m.dead?'—':'WEB 0'+m.server[1]+(m.down&&m.ip?' · DOWN':'')}</strong></div><div><small>서버가 보는 출발지</small><strong>${m.dead||m.ip&&m.down?'—':m.src}</strong></div>${m.asym?'<button data-op="fix">Automap 적용</button>':''}`;
 el('table').innerHTML=items.map((r,i)=>`<tr data-row="${i}"><td><button data-index="${i}" aria-label="${i+1}단계 보기">0${i+1}</button></td><td>${r.from} → ${r.to}</td><td><code>${r.source}</code></td><td><code>${r.destination}</code></td><td>${r.type}</td><td style="color:${colors[r.c]}">${r.op}</td></tr>`).join('');
 el('notes').innerHTML=`<p><b>${options.layout[state.layout]}</b>　${m.one?'클라이언트 측 라우터와 서버가 공용 VLAN에 연결됩니다. BIG-IP를 반환 경로에 넣거나 SNAT를 사용해야 VIP 응답이 유지됩니다.':m.inline?'VLAN 그룹을 이용한 L2 인라인 예시입니다. 동일 IP 대역에서 물리 경로를 강제하며 별도 우회 링크는 없습니다.':'외부 VLAN과 내부 VLAN을 분리합니다. 라우터 경유 선택 시 내부망에서 외부 라우터로 가는 별도 경로가 있다고 가정합니다.'}</p>
 <p><b>${options.vs[state.vs]} · ${options.tls[state.tls]}</b>　${m.tlsText} ${m.ip?'목적지 변환 없이 WEB 01로 라우팅합니다.':'풀은 Round Robin이며 지속성, OneConnect와 재시도는 제외했습니다. 새 연결을 누르면 다음 가용 멤버를 선택합니다.'}</p>
 <p><b>주소 변환</b>　Automap은 서버 측 ${m.pair?'Floating ':''}Self IP ${ipSet.self}, SNAT Pool은 ${ipSet.nat}을 사용합니다. 포트는 설명용 예시이며 실제 할당은 포트 보존 정책과 연결 상태에 따라 달라집니다.</p>
 <p><b>장애 가정</b>　상태 확인과 장애 감지가 끝난 뒤의 신규 연결을 추적합니다. HA는 설정 동기화 완료, 자동 원복 꺼짐, 연결 미러링 미사용을 가정합니다. A 복구 후 자동으로 B에서 A로 이동하지 않습니다. 기존 연결은 끊길 수 있습니다.</p>
 <p>교육용 논리 흐름입니다. 실제 트래픽을 송신하지 않으며 TCP 핸드셰이크, ARP, 실제 절체 시간은 재현하지 않습니다. 애니메이션 속도는 네트워크 지연과 무관합니다.</p>`;
 focusStep();play(start&&!matchMedia('(prefers-reduced-motion: reduce)').matches);
 }
 const presets=[{}, {layout:'one',snat:'none',gw:'router'}, {tls:'bridge',snat:'pool'}, {event:'fail',owner:'b'}, {vs:'ip',snat:'none',tls:'pass'}];
 function change(k,v){
 if(k==='event'){
 if(v==='recover'){state.owner=state.event==='fail'&&state.ha==='pair'?'b':state.owner;state.member='1'}
 else state.member='1';
 }
 state[k]=v;if(k==='event'&&v==='ok')state.owner='a';chosen=-1;render(true)
 }
 lab.oninput=e=>{
 const k=e.target.dataset.local;
 if(k&&Object.hasOwn(labels,k)){
  dirty=true;play(false);el('iperror').textContent='편집 중입니다. 주소 적용을 누르면 구성도에 반영됩니다.';
  if(k==='self'&&state.gw==='f5'&&state.layout!=='inline'&&el('serverGW').value===ipSet.self)el('serverGW').dataset.follow='yes';
  if(k==='serverGW')delete el('serverGW').dataset.follow;
  if(k==='self'&&el('serverGW').dataset.follow)el('serverGW').value=e.target.value;
 }
 if(k||e.target===el('createSelf')||e.target===el('route'))updateConfig();
 };
 lab.onchange=e=>{const k=e.target.dataset.set;if(k){const value=e.target.value;if(dirty&&!commitAddresses()){e.target.value=state[k];return}change(k,value)}};
 el('progress').oninput=e=>{const n=+e.target.value*items.length/1000;seek(Math.floor(n),n===items.length?1:n%1)};
 function inspect(key){
 const m=compute(), info=el('inspect'),n=state.snat==='none',i=key==='s1'?1:2;
 const isAdc=key==='a'||key==='b',status=key==='a'&&m.fault?'Down':key===m.adc?'Active':'Standby';
 const target='WEB 0'+i,ip=ipSet['s'+i],failed=i===1&&m.down;
 const lines={
 c:['Client · '+ipSet.client,'접속 대상 '+m.front+':443 · 임시 포트 '+(52104+connection)+' · '+(m.ip?'실제 서버로 접속합니다.':'클라이언트는 응답 출발지로 VIP를 기대합니다.')],
 r:['Gateway · '+ipSet.gateway,m.bypass?'서버 반환 패킷을 BIG-IP에 전달하지 않고 클라이언트로 라우팅합니다.':'클라이언트 대역과 서비스망을 연결합니다. 응답은 BIG-IP를 거쳐 돌아옵니다.'],
 x:['서버 GW · '+ipSet.serverGW,m.one?'한 VLAN에서 VIP 수신과 서버 전달이 모두 이뤄집니다.':m.inline?'같은 IP 대역의 양쪽 VLAN을 브리지로 연결해 왕복 경로를 강제합니다.':'외부 Self IP '+ipSet.outside+'와 내부 Self IP '+ipSet.self+'를 사용합니다.']
 };
 const [title,detail]=lines[key]||(isAdc?['BIG-IP '+key.toUpperCase()+' · '+status,status==='Active'?options.vs[state.vs]+' · '+options.snat[state.snat]+' · '+m.tlsText:status==='Down'?'장애로 신규 요청을 처리하지 않습니다.':'대기 장비입니다. 활성 장비 장애 시 트래픽 그룹을 인계합니다.']:[target+' · '+ip+':'+(state.tls==='off'?'80':'443'),failed?'상태 확인 실패 · 서비스 중단':m.ip&&i===2?'Forwarding (IP) 예시에서는 WEB 01만 대상입니다.':(m.server===key&&!m.dead?'현재 요청이 도달하는 서버입니다. ':'현재 연결은 이 서버를 사용하지 않습니다. ')+(n?'SNAT가 없어 원본 클라이언트 IP를 봅니다.':'SNAT 사용 시 출발지는 '+m.src+'입니다.')]);
 info.innerHTML='<div><strong>'+title+'</strong><p>'+detail+'</p></div><button data-op="dismiss" aria-label="세부 정보 닫기">×</button>';info.hidden=false;
 }
 lab.addEventListener('keydown',e=>{if(e.target.dataset.node&&['Enter',' '].includes(e.key)){e.preventDefault();inspect(e.target.dataset.node)}});
 lab.onclick=async e=>{
 const node=e.target.closest('[data-node]');if(node){inspect(node.dataset.node);return}
 const tr=e.target.closest('[data-row]');if(tr){seek(+tr.dataset.row,.5);return}
 const b=e.target.closest('button');if(!b)return;
 const d=b.dataset;
 if(d.tab!==undefined){tab=Number(d.tab);updateConfig();return}
 if(d.op==='edit'){el('editor').open=true;el('editor').scrollIntoView({block:'start'});return}
 if(d.op==='tmsh'){el('configbox').scrollIntoView({block:'start'});return}
 if(d.op==='examples'){for(const k in custom)delete custom[k];state.gw='f5';render();return}
 if(d.op==='apply'){commitAddresses();return}
 if(d.op==='copy'){try{await navigator.clipboard.writeText(el('code').textContent);el('copied').textContent='복사했습니다.'}catch{const range=document.createRange();range.selectNodeContents(el('code'));getSelection().removeAllRanges();getSelection().addRange(range);el('copied').textContent='선택한 명령을 직접 복사하세요.'}return}
 if(d.op==='download'){const link=document.createElement('a');link.href=URL.createObjectURL(new Blob([el('code').textContent+'\n'],{type:'text/plain'}));link.download='BIGIP-'+state.layout+'-'+(tab+1)+'.txt';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),10000);return}
 if(dirty&&d.op!=='reset'&&(d.preset!==undefined||d.option||['ssl','share','fix','new'].includes(d.op))&&!commitAddresses())return;
 if(d.option)return change(d.option,d.value);
 if(d.preset!==undefined||d.op==='reset'){
 if(d.op==='reset'){for(const k in custom)delete custom[k];for(const k in cfgDefaults)el(k).value=cfgDefaults[k];for(const k of ['include','createSelf','route'])el(k).checked=false;tab=1} connection=0;chosen=+(d.preset||0);state={...defaults,...presets[chosen]};render(true);return
 }
 switch(d.op){
 case 'dismiss':el('inspect').hidden=true;break;
 case 'play':if(!playing&&ratio===1){step=0;ratio=0;focusStep()}play(!playing);break;
 case 'prev':seek(step-1,.5);break;
 case 'next':seek(step+1,.5);break;
 case 'speed':speed=({1:2,2:0.5,0.5:1})[speed];b.textContent=speed+'×';break;
 case 'loop':repeat=!repeat;b.setAttribute('aria-pressed',String(repeat));break;
 case 'new':connection=(connection+1)%4000;if(state.vs!=='ip'&&state.event!=='server')state.member=state.member==='1'?'2':'1';render(true);break;
 case 'fix':change('snat','auto');break;
 case 'expand':lab.classList.toggle('tl-full');b.title=lab.classList.contains('tl-full')?'확대 종료':'화면 확대';b.setAttribute('aria-label',b.title);lab.scrollTop=0;break;
 case 'ssl':{
 if(addressErrors(ipSet).length){el('editor').open=true;return}
 const m=compute();
 sslContext={params:String(new URLSearchParams({...state,connection,...custom})),mode:state.tls,client:ipSet.client,front:m.front,server:ipSet[m.server],source:m.src,unit:m.adc.toUpperCase(),layout:options.layout[state.layout],vs:state.vs,issue:m.dead||m.asym||(m.ip&&m.down),name:/^[A-Za-z][A-Za-z0-9_-]{0,47}$/.test(el('name').value)?el('name').value+'_vs443':'lab_web_vs443'};
 location.hash='ssl-lab';break
 }
 case 'share':{
 const include=el('include').checked;
 const link=location.href.split('#')[0]+'#traffic/'+new URLSearchParams({...state,connection,...(include?custom:{})});
 try{await navigator.clipboard.writeText(link);notify(include?'IP 포함 구성 링크를 복사했습니다.':'입력 IP와 프로파일을 제외한 링크를 복사했습니다.')}catch{prompt('구성 링크를 복사하세요.',link)}break;
 }
 }
 };
 const escFull=e=>{if(e.key==='Escape'&&lab.classList.contains('tl-full'))lab.querySelector('[data-op="expand"]').click()};
 document.addEventListener('keydown',escFull);
 window.addEventListener('hashchange',()=>{cancelAnimationFrame(frame);compact.removeEventListener('change',resizeScene);document.removeEventListener('keydown',escFull);lab.classList.remove('tl-full')},{once:true});
 const resizeScene=()=>{if(!addressErrors(ipSet).length){diagram(compute());focusStep()}};
 compact.addEventListener('change',resizeScene);
 connection=Math.min(3999,Math.abs(parseInt(parsed.get('connection'),10)||0));
 chosen=params?-1:0;
 render(true)
}

let sslContext;
function sslLab(){
 document.title='SSL Decryption Lab | F5 Solution Hub';
 const root=$('page');
 const c=sslContext||{client:'192.0.2.10',front:'198.51.100.42',source:'203.0.113.254',server:'203.0.113.11',mode:'bridge',unit:'A',layout:'Two-arm',name:'lab_web_vs443',vs:'std'};
 const modes={off:'Offloading',bridge:'Bridging',pass:'Passthrough'};
 let mode=c.mode,tab=0,side=0,reply=false,vs='/Common/'+c.name;
 const names=['동작 원리','사전 점검','패킷 캡처','Wireshark 설정','결과 검증','문제 해결','원복'];
 const paths=['M4 5H36V26H4ZM15 33H25M20 26V33M10 12L14 16L10 20M18 20H25','M3 20H13L23 10H36M30 4L36 10L30 16M13 20L23 30H36M30 24L36 30L30 36','M4 5H36V17H4ZM4 23H36V35H4ZM10 11H12M10 29H12M22 11H31M22 29H31'];
 const node=(i,title,addr)=>`<div class="sl-node"><svg viewBox="0 0 40 40" aria-hidden="true"><path d="${paths[i]}"/></svg><b>${title}</b><code>${addr}</code></div>`;
 const link=(n,txt,plain=false)=>`<button class="sl-wire ${plain?'plain':''}" data-side="${n}" aria-pressed="${side===n}"><b>${n?'B':'A'} · ${txt}</b><i></i><span>${n?'Server side':'Client side'}</span></button>`;
 const cmd=(t,s)=>`<section class="sl-cmd"><header>${t}<button data-slcopy>복사</button></header><pre><code>${esc(s)}</code></pre></section>`;
 const shot=(i,title)=>`<figure><button data-slzoom="${i}"><img alt="${title}" src="${sslFigures[i]}"></button><figcaption>F5 CloudDocs · Lab 11　/　${title}　·　클릭하여 확대</figcaption></figure>`;
 const url='https://clouddocs.f5.com/training/community/adc/html/class4/module1/';
 const titles=['어디서 TLS가 종료될까요?','트래픽을 처리하는 장비와 VS 확인','테스트 연결 한 건을 양쪽에서 관찰','세션 로그 연결과 스트림 열기','평문이 보이는 구간 판별','증상별 점검 순서','실습 종료 및 자료 정리'];
 function draw(){
 const off=mode==='off',pass=mode==='pass',bridge=mode==='bridge',port=off?80:443;
 const host=side?c.server:c.front,src=side?c.source:c.client,p=side?port:443;
 const filter='ip.addr == '+src+' && ip.addr == '+host+' && tcp.port == '+p;
 const a='host '+c.client+' and host '+c.front+' and tcp port 443',b='host '+c.source+' and host '+c.server+' and tcp port '+port;
 const info=pass?'TLS는 클라이언트와 원본 서버 사이에서 유지됩니다. BIG-IP에서 평문 HTTP를 볼 수 없습니다.':side?(off?'BIG-IP가 서버로 HTTP를 보냅니다. 이 구간은 키 로그 없이 확인할 수 있습니다.':'BIG-IP가 클라이언트 역할로 새 TLS 연결을 맺습니다. A의 로그만으로 B를 분석할 수 없습니다.'):'BIG-IP의 Client SSL 프로파일에서 TLS를 종료합니다. 클라이언트와 VIP 사이의 세션을 선택하세요.';
 const pair=reply?[host+':'+p,src]:[src,host+':'+p];
 const guide=[
 ()=>`<div class="sl-cols">${Object.entries(modes).map(([k,v],i)=>`<button data-mode="${k}" aria-pressed="${mode===k}"><small>0${i+1}　/　${['TLS → HTTP','TLS → TLS','End-to-end TLS'][i]}</small><strong>${v}</strong>${['Client SSL에서 종료합니다. B의 HTTP 응답과 A의 응답을 비교하세요.','Client SSL과 Server SSL을 모두 사용합니다. 두 세션의 협상 결과와 스트림 번호를 따로 기록하세요.','BIG-IP가 TLS를 종단하지 않습니다. 양쪽에서 동일한 TLS 대화가 전달되는지 살펴보세요.'][i]}</button>`).join('')}</div><p>상단 구성도의 A 또는 B를 누르면 해당 구간의 주소와 필터가 바뀝니다. 화살표는 현재 선택한 방향을 표시합니다. 요청과 응답은 버튼으로 전환합니다.</p>`,
 ()=>`<p>승인된 격리 랩에서 합성 데이터로 실습하세요. BIG-IP Bash에서 실행하며, HA 환경은 대상 트래픽 그룹의 실제 소유 장비를 확인합니다.</p><label>Virtual Server 전체 경로 <input id="sl-vs" value="${vs}" maxlength="100"></label><button data-vs>경로 적용</button><span role="status"></span>${cmd('BIG-IP · Bash / 조회 전용',`tmsh show sys version
tmsh show cm failover-status
tmsh show cm traffic-group
tmsh list ltm virtual ${vs} destination pool profiles
tmsh show ltm virtual ${vs}
tmsh list sys db tcpdump.sslprovider
df -h /var/tmp`)}<p>${pass?'Client SSL과 Server SSL이 모두 없는지':bridge?'Client SSL과 Server SSL이 각각 clientside, serverside인지':'Client SSL이 있고 Server SSL이 없는지'} 확인하세요. 사용자 정의 프로파일이면 부모와 context까지 확인합니다. HA가 없으면 HA 조회는 생략합니다. tcpdump.sslprovider 출력의 현재 value를 장비명과 함께 작업 기록에 적습니다. 기본값인 default-value와 구별하세요. 기존 값이 불분명하면 DB를 변경하지 마세요.</p>`,
 ()=>`<p><b>시작 전 확인</b>　이 실습은 일반 PCAP을 수집합니다. F5 Lab 10의 진단 캡처와 달리 이 파일만으로 session.pms를 만들 수 없습니다. 확장자를 바꾸거나 빈 파일을 만들어도 동작하지 않습니다.</p><p>① BIG-IP에 SSH로 접속합니다. (tmos) 프롬프트라면 권한이 있는 Bash 세션으로 이동한 뒤 실행합니다. 실제 주소와 SNAT 변환값을 먼저 대조하세요. 아래 일반 캡처는 세션 키를 담지 않습니다. Wireshark 단계에서는 같은 테스트 연결의 승인된 키 로그 또는 공개 실습 샘플을 사용합니다.</p>${cmd('BIG-IP · Bash / A + B · 최대 60초 또는 2,000패킷',`umask 077
CAP=$(mktemp /var/tmp/ssl-lab.XXXXXXXX) && timeout 60 tcpdump -nni 0.0:nnn -s0 -c 2000 -w "$CAP" '(${a}) or (${b})'
printf '%s\\n' "$CAP"`)}<p>② 캡처가 시작되면 별도 테스트 PC에서 새 요청을 발생시키세요. 아래 lab.example.test는 인증서 SAN과 일치하는 실습 도메인으로 바꾸고 테스트 CA를 신뢰하도록 설정합니다. HTTP/1.1로 고정해 스트림 확인을 단순화합니다.</p>${cmd('Windows · PowerShell / 테스트 요청',`curl.exe --http1.1 --resolve "lab.example.test:443:${c.front}" https://lab.example.test/health`)}<p>③ 응답 직후 Ctrl+C로 정지하고 dropped 수치를 확인합니다. WinSCP의 SFTP로 출력된 파일을 분석 PC의 실습 전용 폴더에 lab.pcap으로 저장하세요. 경로가 보이지 않으면 같은 Bash 창에서 아래 명령을 실행합니다. 파일이 비어 있거나 패킷 수가 0이면 다음 단계로 넘어가지 마세요.</p>${cmd('BIG-IP · Bash / 파일 크기와 첫 3개 패킷 확인',`printf '%s\\n' "$CAP"
ls -lh -- "$CAP"
tcpdump -nn -r "$CAP" -c 3`)}<p> B가 비어 있으면 SNAT, 실제 풀 멤버, 재사용 연결을 확인합니다.</p>${cmd('선택한 '+(side?'B':'A')+' 구간만 확인할 때 · BPF 필터',side?b:a)}<p>F5 Lab 10의 <code>--f5 ssl</code>은 세션 비밀정보가 포함될 수 있는 별도 진단 방식입니다. LinkedIn 예시는 iRule로 양쪽을 구분합니다. 여기서는 운영 로그에 키를 기록하는 iRule을 배포하지 않습니다.</p>`,
 ()=>`<p>${info}</p><div class="sl-note"><b>분석 PC에서 파일 확인</b><p>파일 탐색기에서 실습 폴더를 열고 주소창에 powershell을 입력한 후 Enter를 누릅니다. 아래 명령은 파일 이름과 크기만 확인합니다.</p>${cmd('Windows · PowerShell / 준비물 확인',String.raw`Get-Item -LiteralPath '.\lab.pcap', '.\session.pms' | Select-Object Name,Length
Test-Path "$env:ProgramFiles\Wireshark\tshark.exe"`)}<p>키 로그가 없거나 0바이트라면 해당 TLS 세션의 HTTP 본문 확인은 여기서 중단하세요. 파일이 존재하더라도 같은 연결에서 나온 자료인지 별도 확인이 필요합니다. HTTP 평문 구간은 키 로그가 필요 없습니다. False가 나오면 TShark 설치 위치를 확인하세요.</p></div><div class="sl-panes"><div><h3>01　Preferences → Protocols → TLS</h3><p>Windows에서 Edit → Preferences (Ctrl+,)를 열고 Protocols 목록의 TLS를 선택합니다. 오른쪽 <b>(Pre)-Master-Secret log filename</b> 옆 Browse를 누르고 해당 실습 연결에 맞는 키 로그 파일을 선택합니다. RSA keys list나 TLS debug file은 다른 항목입니다.</p><p>두 Reassemble 옵션을 확인한 뒤 OK를 누르고 File → Open으로 lab.pcap을 엽니다. 이미 열려 있다면 Ctrl+R로 다시 불러옵니다.</p><p>키 로그가 없다면 <a href="https://wiki.wireshark.org/TLS#example-capture-file" target="_blank" rel="noopener">Wireshark 공식 예제</a>의 dump.pcapng와 premaster.txt를 한 쌍으로 사용하세요. 예제에는 아래 IP 조건을 빼고 http 또는 http2만 적용합니다.</p></div>${shot(0,'TLS 설정 · Browse')}</div><div class="sl-panes"><div><h3>02　Display Filter → Follow</h3><p>상단 표시 필터에 아래 조건을 넣고 Enter를 누릅니다. HTTP/1.1 패킷 우클릭 → Follow → HTTP Stream에서 양방향 본문을 비교합니다. HTTP/2는 HTTP/2 Stream을 선택하고 원하는 stream ID를 확인합니다.</p>${cmd('현재 '+(side?'B':'A')+' 구간 · 표시 필터','('+filter+') && (http || http2)')}<p>F5 전용 트레일러가 있는 자료는 Wireshark 4.2 미만에서 Analyze → Enabled Protocols → F5 TLS를 확인하세요. 일반 PCAP에는 이 설정만으로 키가 생기지 않습니다.</p></div>${shot(1,'Follow → HTTP Stream')}</div>`,
 ()=>`<p>아래 항목은 실측 결과가 아닌 판정 기준입니다. 선택한 구간의 주소부터 좁히고 조건을 하나씩 적용하세요.</p>${cmd('01 · 대상 확인',filter)}${side&&off?'':cmd('02 · Client Hello / Server Hello','('+filter+') && (tls.handshake.type == 1 || tls.handshake.type == 2)')}${cmd('03 · HTTP 요청 및 응답','('+filter+') && (http || http2)')}<p>${off?'B에 HTTP가 보여도 A의 복호화 성공을 뜻하지 않습니다. 반드시 A의 VIP:443으로 필터링한 뒤 확인하세요.':bridge?'A와 B에서 각각 요청 경로, 응답 상태, 시간 순서를 대조합니다. 서로 다른 TCP 스트림 번호를 사용하고, 서버 연결 재사용 시 B의 핸드셰이크가 앞서 있을 수 있습니다.':'BIG-IP 일반 캡처에 TLS Application Data만 보이는 것이 정상입니다. 실습 종단의 일치하는 키 로그가 있을 때만 HTTP를 확인할 수 있습니다.'} 정상 기준은 테스트 URI와 실제 응답 코드가 같은 요청 흐름에 보이는 것입니다.</p>${cmd('분석 PC · PowerShell / 동일 PCAP과 실습 키 로그가 있을 때',String.raw`& "$env:ProgramFiles\\Wireshark\\tshark.exe" -r .\\lab.pcap -o "tls.keylog_file:$PWD\\session.pms" -Y "(${filter}) && (http || http2)" -T fields -e frame.number -e tcp.stream -e http.request.method -e http.response.code -e http2.streamid`)}`,
 ()=>[['A에 패킷이 없음','활성 장비, VIP와 클라이언트 주소, 캡처 시작 시각을 확인합니다. NAT 앞뒤 주소를 구분하세요.'],['B에서 패킷이 안 보임','선택 멤버, 포트, SNAT 주소를 확인합니다. WAF 차단 또는 BIG-IP 자체 응답이면 서버 요청이 없을 수 있습니다.'],['Handshake가 없음','기존 연결 재사용 여부를 확인하고 캡처 시작 후 새 테스트 연결을 생성합니다.'],['TLS만 보임','파일과 키 로그가 동일 세션인지 확인합니다. Bridging이면 A와 B를 분리하고 HTTP/2 협상 여부를 확인합니다.'],['TLS Alert 또는 인증서 오류','SNI, 인증서 SAN, CA 체인과 각 구간의 TLS 버전을 대조합니다. 인증서 검증은 유지하세요.'],['본문이 일부만 보임','tcp.analysis.retransmission 및 tcp.analysis.lost_segment로 누락을 점검하고 TLS 재조립 옵션과 캡처 길이를 확인합니다.']].map(([t,d])=>`<details><summary>${t}</summary><p>${d}</p></details>`).join(''),
 ()=>`<p>이 가이드의 일반 캡처 명령은 VS, iRule, DB를 변경하지 않습니다. 별도 진단 작업을 했다면 작업 전 기록에 맞춰 변경한 항목만 원복합니다.</p>
<h3>01　캡처 종료 및 현재 상태 확인</h3><p>캡처를 시작한 터미널에서 Ctrl+C를 누릅니다. 이미 종료되어 프롬프트가 보이면 생략하세요. 다른 작업자의 tcpdump는 종료하지 마세요.</p>
${cmd('BIG-IP · Bash / 대상 장비와 현재값 확인',`hostname
tmsh list sys db tcpdump.sslprovider`)}
<h3>02　별도 진단으로 변경한 경우에만 원복</h3>
<p><b>작업 전 disable → 현재 enable</b>이고 본인이 이 작업 중 변경한 경우에만 아래 명령을 실행합니다. 작업 전부터 enable이었거나 변경 이력이 불확실한 경우에는 실행하지 마세요. 변경한 장비별로 value가 작업 전과 일치하는지 확인합니다.</p>
${cmd('BIG-IP · Bash / 기존 값이 disable이었던 경우만',`tmsh modify sys db tcpdump.sslprovider value disable
tmsh list sys db tcpdump.sslprovider`)}
<h3>03　분석 PC와 장비 정리</h3><p>Wireshark → Edit → Preferences → Protocols → TLS에서 기존 로그 경로를 복구합니다. 이전에 비어 있었다면 경로를 지우고 OK를 누릅니다. 실습 파일을 닫고 보관 정책을 확인한 뒤 본인이 만든 임시 복사본만 지웁니다.</p>
${cmd('Windows · PowerShell / 실습 폴더에서 각 파일 확인 후 삭제',String.raw`Get-Location
Get-Item -LiteralPath '.\lab.pcap', '.\session.pms' | Select-Object FullName,Length
Remove-Item -LiteralPath '.\lab.pcap' -Confirm
Remove-Item -LiteralPath '.\session.pms' -Confirm`)}
<p>아래 장비 삭제 명령은 3단계의 CAP 변수가 남아 있는 동일한 Bash 창에서만 동작합니다. 파일 경로 확인 후 삭제에 동의하세요. 마지막으로 VS가 작업 전과 같은 상태인지 확인합니다.</p>${['캡처를 종료하고 테스트 요청을 중지했습니다.','Wireshark에서 실습 키 로그 경로를 이전 값으로 복구했습니다.','승인된 보관본 이외의 PCAP과 키 로그를 장비 및 분석 PC에서 정리했습니다.','기존 프로파일, iRule, DB 값과 서비스 응답을 다시 확인했습니다.'].map(t=>'<label class="sl-check"><input type="checkbox"> '+t+'</label>').join('')}<output>0 / 4 완료</output>${cmd('BIG-IP · 같은 Bash 세션 / 파일 확인 후 개별 삭제',`case "$CAP" in /var/tmp/ssl-lab.????????) ls -lh -- "$CAP" && rm -i -- "$CAP" ;; esac
tmsh list sys db tcpdump.sslprovider
tmsh show ltm virtual ${vs}`)}`
 ];
 root.innerHTML=`<article id="ssl-lab"><header><div><small>BIG-IP LTM　 /　 PACKET ANALYSIS</small><h1>SSL Decryption Lab</h1></div><button data-return>트래픽 시뮬레이터 ↗</button></header>
 <section class="sl-map"><header><b>${sslContext?'시뮬레이터 연동':'실습 예시'}　·　${c.layout}</b><div>${Object.keys(modes).map(k=>`<button data-mode="${k}" aria-pressed="${mode===k}">${modes[k]}</button>`).join('')}</div></header>
 ${c.issue?'<p>현재 시뮬레이터는 장애 또는 비대칭 경로입니다. 아래는 정상 동작 기준이며 시뮬레이터에서 복구 후 재확인하세요.</p>':''}
 <div class="sl-net ${reply?'sl-back':''}">${node(0,'Client',c.client)}${link(0,pass?'TLS': 'TLS ①')}${node(1,'BIG-IP '+c.unit,c.front+':443')}${link(1,off?'HTTP':pass?'TLS':'TLS ②',off)}${node(2,'Origin',c.server+':'+port)}</div>
 <div class="sl-info"><button data-dir>${reply?'요청 보기 →':'← 응답 보기'}</button><div><b>${reply?'응답':'요청'} · ${side?'B':'A'}　${pair.join(' → ')}</b><br>${info}</div></div></section>
 <nav>${names.map((t,i)=>`<button data-step="${i}" aria-pressed="${tab===i}">${i+1}. ${t}</button>`).join('')}</nav>
 <section class="sl-sheet"><small>STEP 0${tab+1}　/　07</small><h2>${titles[tab]}</h2>${guide[tab]()}<header><button data-step="${tab-1}" ${tab?'':'disabled'}>← 이전</button><button data-step="${(tab+1)%7}">${names[(tab+1)%7]} →</button></header></section>
 <footer>참고 자료　<a href="${url}lab10.html">F5 Lab 10</a> · <a href="${url}lab11.html">F5 Lab 11 · 화면 출처</a> · <a href="https://wiki.wireshark.org/TLS">Wireshark TLS</a> · <a href="https://www.linkedin.com/pulse/decrypting-https-traffic-f5-comprehensive-guide-ssl-bridging-t%C3%B6r-3n0af/">Sergen Tör · SSL Bridging</a> · <a href="https://my.f5.com/manage/s/article/K31793632">MyF5 K31793632</a></footer>
 <dialog aria-label="Wireshark 화면 확대"><button>닫기 ×</button><img alt="Wireshark 실습 화면"></dialog></article>`;
 const lab=$('ssl-lab');
 lab.onchange=()=>{const out=lab.querySelector('output');if(out)out.textContent=lab.querySelectorAll('input:checked').length+' / 4 완료'};
 lab.onclick=async e=>{
 const btn=e.target.closest('button');if(!btn)return;e.stopPropagation();const d=btn.dataset;
 if(btn.closest('dialog'))return btn.closest('dialog').close();
 if(d.slzoom!=null){const dialog=lab.querySelector('dialog');dialog.querySelector('img').src=sslFigures[d.slzoom];dialog.showModal();return}
 if('slcopy' in d){const code=btn.closest('section').querySelector('code');try{await navigator.clipboard.writeText(code.textContent);btn.textContent='복사 완료'}catch{const r=document.createRange();r.selectNodeContents(code);getSelection().removeAllRanges();getSelection().addRange(r);btn.textContent='Ctrl+C'}return}
 if('return' in d){const q=new URLSearchParams(c.params||{client:c.client,vip:c.front,self:c.source,outside:'198.51.100.254',gateway:'198.51.100.1',s1:c.server,s2:'203.0.113.12'});q.set('tls',mode);if(!pass)q.set('vs','std');sslContext={...c,vs:q.get('vs')||'std',mode,params:q.toString()};location.hash='traffic/lab';return}
 if('vs' in d){const v=$('sl-vs').value.trim();if(!/^\/[A-Za-z0-9_-]+\/[A-Za-z0-9_][A-Za-z0-9_.-]*$/.test(v)){btn.nextElementSibling.textContent=' /파티션/이름 형식만 지원합니다.';return}vs=v}
 if(d.mode)mode=d.mode;
 if('dir' in d)reply=!reply;
 if(d.side!=null)side=+d.side;
 if(d.step!=null)tab=+d.step;
 const checks=[...lab.querySelectorAll('input:checked')].map(i=>[...lab.querySelectorAll('input')].indexOf(i));
 draw();
 if(tab===6)for(const i of checks){const t=$('ssl-lab').querySelectorAll('input')[i];t.checked=true;t.dispatchEvent(new Event('change',{bubbles:true}))}
 if(d.step!=null)$('ssl-lab').querySelector('nav').scrollIntoView({block:'start',behavior:'instant'});
 };
 }
 draw()
}

const sslFigures=['data:image/webp;base64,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','data:image/webp;base64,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'];

'use strict';
const $ = id => document.getElementById(id);
const all = selector => Array.from(document.querySelectorAll(selector));
const {items, scenarios,overview,hardware} = JSON.parse($('dataset').textContent);
const byId = new Map(items.map(item => [item.id, item]));
byId.set(overview.id,overview);
// Use cases share the reader, but never occupy a saved product or comparison slot.
const examples=scenarios.filter(s=>s.guide);
const readers=new Map([...byId,...examples.map(s=>[s.guide.id,s.guide])]);
const guideURL=(p,i=0)=>(p.slug?'#cases/'+p.slug:'#product/'+p.id)+(i?'/'+(i+1):'');
const guideSelector='a[href^="#product/"],a[href^="#cases/"]';
const pqcById=new Map(byId.get('pqc').brochure.related.map(([id,text,url])=>[id,{text,url}]));
const families = {all:'전체',bigip:'BIG-IP',xc:'Distributed Cloud',nginx:'NGINX',ai:'AI 보안',platform:'플랫폼 · 관리'};
const paths = {
  expand:'M9 3H3v6m12-6h6v6M3 15v6h6m6 0h6v-6',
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
function source(p){return `<a class="btn primary" href="${esc(p.url)}" rel="noopener" target="_blank">${p.slug?(p.slug==='s3'?'DevCentral 원문':'참고 원문'):'공식 자료'} ${icon('outside')}</a>`}
function saveBtn(p){return `<button class="save" data-save="${p.id}" aria-label="${esc(p.name)} 저장" aria-pressed="${saved.includes(p.id)}" title="저장함에 추가 또는 해제">${icon('bookmark')}</button>`}
const norm=s=>s.normalize('NFKC').toLowerCase().replace(/[\s·._\-/]/g,'');
const keywords=items.map(p=>norm([p.id,p.name,p.full,p.tagline,p.summary,...p.features,...p.tags,pqcById.has(p.id)?'PQC 양자내성암호 '+pqcById.get(p.id).text:'',...p.when,...p.details,...p.brochure.headline,p.brochure.mapTitle,...p.brochure.features.flatMap(a=>a.slice(1)),...p.brochure.modes.map(m=>m[0]),p.example,p.flowNote,p.check,p.limit,p.verify,p.success,families[p.category],p.category==='nginx'?'엔진엑스 ningx':''].join(' ')));
function card(p){
 return `<article class="card" data-cat="${p.category}">
  <div class="card-top">${symbol(p)}<span class="family">${families[p.category]}</span>${saveBtn(p)}</div>
  <div><h3><a href="#product/${p.id}">${esc(p.name)}</a></h3></div>
  <p>${esc(p.summary)}</p>
  <div class="card-foot"><button class="check" aria-label="${esc(p.name)} 비교" data-compare="${p.id}" aria-pressed="${chosen.includes(p.id)}">비교</button><span class="detail-link">개념도 ${icon('arrow')}</span></div>
 </article>`
}
function updateCounts(){
 $('save-count').textContent=saved.length+hubSaved.length;$('save-count').hidden=!saved.length&&!hubSaved.length;
 $('compare-count').textContent=chosen.length;$('compare-count').hidden=!chosen.length;
 all('[data-save]').forEach(b=>b.setAttribute('aria-pressed',saved.includes(b.dataset.save)));
 all('[data-compare]').forEach(b=>{
   const selected=chosen.includes(b.dataset.compare);
   b.setAttribute('aria-pressed',selected);
   if(b.classList.contains('btn'))b.innerHTML=icon(selected?'check':'plus')+(selected?'비교 해제':'비교 추가')
 });
 $('tray').hidden=!chosen.length||page==='compare'||page==='cases'||page==='hardware'||page==='re-ce'||page==='owasp'||page==='api-ops'||page==='api-intro'||page==='api-compare'||page==='xc-packages'||page==='ssl-lab'||page==='traffic'||page==='cert'||page==='tmsh';
 $('tray').innerHTML=`<div class="tray-info"><strong>비교 선택 ${chosen.length} / 3</strong>${chosen.map(id=>`<button data-compare="${id}" aria-label="${esc(byId.get(id).name)} 비교 해제">${esc(byId.get(id).name)} ${icon('x')}</button>`).join('')}</div><a class="btn primary" href="#compare">비교하기 ${icon('arrow')}</a>`
}
// AI security overview is an illustration in the catalog, not a product slot.
const aiMap=$('ai-overview');
function expandAI(open){
 $('ai-fold').setAttribute('aria-expanded',String(open));
 $('ai-fold').querySelector('span').textContent=open?'접기':'펼치기';
 $('ai-map-body').hidden=!open;
}
function highlightAI(zone){
 aiMap.dataset.focus=zone;
 all('#ai-overview [data-badge]').forEach(mark=>mark.classList.toggle('ai-marked',mark.dataset.badge===zone));
 $('ai-all').setAttribute('aria-pressed',String(!zone));
 all('#ai-overview [data-ai-zone]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.aiZone===zone)));
 all('#ai-overview [data-area]').forEach(g=>g.classList.toggle('ai-muted',!!zone&&!g.dataset.area.includes(zone)));
 all('#ai-overview .ai-readout p').forEach((p,i)=>p.hidden=i!==Number(zone));
}
function aiMapHash(zone){
 return '#ai-overview'+(zone?'/'+zone:'');
}
function selectAI(zone){
 highlightAI(zone);
 history.replaceState(null,'',aiMapHash(zone));
 const stage=aiMap.querySelector('.ai-stage');
 if(stage.getBoundingClientRect().top<0)stage.scrollIntoView({block:'start'});
}
$('ai-fold').onclick=()=>expandAI($('ai-map-body').hidden);
$('ai-all').onclick=()=>selectAI('');
// The numbered markers mirror the four keyboard-accessible legend buttons.
function toggleArea(zone){selectAI(aiMap.dataset.focus===zone?'':zone)}
all('[data-ai-zone]').forEach(b=>b.onclick=()=>toggleArea(b.dataset.aiZone));
aiMap.querySelector('.ai-topology').onclick=e=>{
 const badge=e.target.closest('[data-badge]');
 if(badge)toggleArea(badge.dataset.badge);
};
// Delivery uses product numbers. Multiple products may share an API path.
const dlMap=$('ai-delivery');
const dlFilters=all('#ai-delivery [data-dl-focus]');
function expandDelivery(open){
 $('dl-fold').setAttribute('aria-expanded',String(open));
 $('dl-fold').querySelector('span').textContent=open?'접기':'펼치기';
 $('dl-body').hidden=!open;
}
// The overview tracks object movement. The detail follows the initiating S3 client.
const storage=$('dl-storage');
const storagePaths=all('#dl-storage [data-s3]');
function showStoragePath(key){
 const path=storagePaths.find(b=>b.dataset.s3===key)||storagePaths[0];
 storage.dataset.path=path.dataset.s3;
 storagePaths.forEach(b=>b.setAttribute('aria-pressed',String(b===path)));
 const [client,object]=Array.from(path.querySelectorAll('span'),s=>s.textContent);
 const verb=path.querySelector('code').textContent;
 $('s3-icon').setAttribute('href','#'+path.dataset.symbol);
 $('s3-client').textContent=client;
 $('s3-verb').textContent=verb;
 $('s3-readout').textContent=verb==='GET'
   ?client+'에서 VIP로 GET 요청을 보내면 MinIO 노드가 응답에 '+object+' 객체를 담아 돌려줍니다.'
   :client+'에서 PUT 요청에 '+object+' 객체를 담아 보내면 MinIO 노드가 저장 결과를 반환합니다.';
}
storagePaths.forEach(b=>b.onclick=()=>{
 showStoragePath(b.dataset.s3);
 history.replaceState(null,'',deliveryHash());
});
$('s3-back').onclick=()=>{
 dlMap.scrollIntoView({block:'start'});
 $('dl-title').focus({preventScroll:true});
};
function deliveryHash(){
 const focus=dlMap.dataset.focus;
 return '#ai-delivery'+(focus?'/'+focus:'')+(focus==='5'&&storage.dataset.path!=='ingest'?'/'+storage.dataset.path:'');
}
function highlightDelivery(value,link){
 const focus=dlFilters.find(b=>b.dataset.dlFocus===value)?.dataset.dlFocus||'';
 const phase=focus==='training'||focus==='inference';
 dlMap.dataset.focus=focus;
 storage.hidden=focus!=='5';
 if(!storage.hidden)showStoragePath(link);
 dlFilters.forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.dlFocus===focus)));
 all('#ai-delivery [data-products]').forEach(g=>{
   const active=phase?g.dataset.phase.split(' ').includes(focus):g.dataset.products.includes(focus);
   g.classList.toggle('ai-muted',!active);
 });
 all('#ai-delivery [data-badge]').forEach(g=>g.classList.toggle('ai-marked',g.dataset.badge===focus));
 const context=dlMap.querySelector('.dl-context');
 all('#ai-delivery .ai-readout p').forEach(p=>{
   p.hidden=(p.dataset.note||'')!==focus;
   if(!p.hidden)context.textContent=focus?p.querySelector('b').textContent:'번호를 누르면 이곳에 제품명이 표시됩니다.';
 });
}
function selectDelivery(value,fromLegend,link){
 const same=dlMap.dataset.focus===value&&(!link||storage.dataset.path===link);
 highlightDelivery(same?'':value,link);
 history.replaceState(null,'',deliveryHash());
 if(!storage.hidden){
   storage.scrollIntoView({block:'start'});
   $('s3-title').focus({preventScroll:true});
 }else if(fromLegend&&dlMap.getBoundingClientRect().top<0)dlMap.scrollIntoView({block:'start'});
}
$('dl-fold').onclick=()=>expandDelivery($('dl-body').hidden);
dlFilters.forEach(b=>b.onclick=()=>selectDelivery(b.dataset.dlFocus,!!b.closest('.ai-key')));
dlMap.querySelector('.ai-topology').onclick=e=>{
 const marker=e.target.closest('[data-badge]');
 if(marker)selectDelivery(marker.dataset.badge,false,marker.dataset.badge==='5'?marker.closest('[data-link]').dataset.link:undefined);
};
all('#ai-jump [data-ai-jump]').forEach(b=>b.onclick=()=>{
 const target=$(b.dataset.aiJump);
 if(target===dlMap)expandDelivery(true);
 if(target===aiMap)expandAI(true);
 if(target===dlMap||target===aiMap){
   const url=target===dlMap?deliveryHash():aiMapHash(aiMap.dataset.focus);
   history.replaceState(null,'',url);
 }
 target.scrollIntoView({block:'start'});
 (target.querySelector('h2')||target).focus({preventScroll:true});
});
function showAIOverview(enabled){
 aiMap.hidden=dlMap.hidden=$('ai-jump').hidden=!enabled;
 if(!enabled&&/^#ai-(overview|delivery)(?:\/|$)/.test(location.hash))history.replaceState(null,'','#explore');
}

function catalog(){
 const favorites=page==='saved';
 const tokens=query.trim().split(/\s+/).map(norm).filter(Boolean);
 const related=!favorites && tokens.length && examples.filter(s=>{
   if(category!=='all'&&!s.steps.some(([id])=>byId.get(id)?.category===category))return false;
   const index=norm([s.title,s.sector,...s.guide.tags,...s.steps.map(([id,,role])=>role||byId.get(id).name)].join(' '));
   return tokens.every(t=>t==='s3'?s.slug==='s3':index.includes(t));
 })||[];
 const caseResults=$('case-results');
 const device=tokens.length===1&&hardware.models.find(m=>norm(m.model)===tokens[0]||norm(m.model)===('r'+tokens[0]));
 const isHw=device||['rseries','장비스펙','장비간단스펙'].includes(norm(query));
 const edge=!favorites && (category==='all'||category==='xc') &&
   (['re','ce','rece','re+ce','xc','f5xc','api','api보안','하이브리드','디스커버리'].includes(norm(query)) ||
    /^(?:f5)?(?:xc)?(?:re(?:\+?ce)?|ce|apidiscovery|api디스커버리|shadowapi)(?:구축방안|구축|단독|구성|하이브리드)?$/.test(norm(query)));
 const ceLab=!favorites && (category==='all'||category==='xc') &&
   /^(?:f5)?(?:xc)?(?:ce(?:단독)?)?(?:apidiscovery|apidiscover|api디스커버리|디스커버리|api보안|api보안구축|apipoc|ce단독|ce|api|xc)(?:구축|구축방안|구축가이드|가이드|테스트|실습)?$/.test(norm(query));
 const oob=!favorites && (category==='all'||category==='xc') &&
   /^(?:f5)?(?:xc)?(?:ce)?(?:oob|outofband|아웃오브밴드|universallogcollector|타사연동|로그수집|earlyaccess|ea|apidiscovery|api디스커버리|디스커버리|api보안|ce)(?:apidiscovery|api디스커버리|디스커버리)?(?:구축|구축방안|구축가이드|가이드|실습|테스트)?$/.test(norm(query));
 const ow=!favorites && /^(?:.*owasp.*|api(?:security|보안|top10|10|[1-9])?|bola|bopla|bfla|ssrf|top10|와스프|오와스프)$/.test(norm(query));
 const ops=!favorites && /^(?:api|.*(?:api운영|drift|드리프트|개발팀|보안팀|명세갱신|secops|apidiscov|api디스커버|api식별|api관리|api자산|운영프로세스|localedition|로컬에디션|shadowapi|zombieapi|inventory|동적경로|거버넌스).*)$/.test(norm(query));
 const intro=!favorites && /^(api|api란|api기초|api입문|api개념|api뜻|api요청|api응답|http|json|상태코드|엔드포인트|날씨api)$/.test(norm(query).replaceAll('?',''));
 const packMatch=!favorites && /패키지|essentials?|enterprise|에센셜|엔터프라이즈|^xc$|^f5xc$/.test(norm(query));
 const vsMatch=!favorites && /akamai|아카마이|noname|노네임|api보안비교|apisecurity비교|api비교|api제품비교|^api$/.test(norm(query));
 caseResults.hidden=!packMatch&&!vsMatch&&!intro&&!ops&&!ow&&!related.length&&!isHw&&!edge&&!ceLab&&!oob;
 caseResults.innerHTML=(packMatch?`<a href="#xc-packages"><span>XC 패키지 비교</span><b>Essentials와 Enterprise 기본 제공량 및 API 보안</b>${icon('arrow')}</a>`:'')+(vsMatch?`<a href="#api-compare"><span>API 보안 비교</span><b>F5 XC, Local Edition과 Akamai API Security (Noname)</b>${icon('arrow')}</a>`:'')+(intro?`<a href="#api-intro"><span>입문 가이드</span><b>API란? 요청과 응답 이해하기</b>${icon('arrow')}</a>`:'')+(ops?`<a href="#api-ops"><span>Local Edition</span><b>F5 API Security 통합 운영 가이드</b>${icon('arrow')}</a>`:'')+(ow?`<a href="#owasp"><span>보안 가이드</span><b>OWASP API Security Top 10</b>${icon('arrow')}</a>`:'')+(oob?`<a href="#re-ce/ce-oob"><span>Early Access</span><b>CE Out-of-Band API Discovery 구축 가이드</b>${icon('arrow')}</a>`:'')+(ceLab?`<a href="#re-ce/ce-discovery"><span>XC 실습</span><b>CE 단독 API Discovery 구축 가이드</b>${icon('arrow')}</a>`:'')+(edge?`<a href="#re-ce"><span>API Discovery</span><b>RE·CE 구축 방안</b>${icon('arrow')}</a>`:'')+(isHw?`<a href="#hardware${device?'/'+device.model:''}"><span>장비 간단 스펙</span><b>${device?'BIG-IP '+device.model:'rSeries 모델 비교'}</b>${icon('arrow')}</a>`:'')+related.map(s=>`<a href="${guideURL(s.guide)}"><span>도입 시나리오</span><b>${esc(s.title)}</b>${icon('arrow')}</a>`).join('');
 hubMatches(caseResults,tokens,favorites);
 const relatedProducts=new Set(related.flatMap(s=>s.steps.map(([id])=>id)));
 const results=items.filter((p,i)=>(!favorites||saved.includes(p.id))&&(relatedProducts.has(p.id)||tokens.every(t=>keywords[i].includes(t))));
 const oldScroll=$('filters').scrollLeft;
 $('filters').innerHTML=Object.entries(families).map(([id,label])=>{
   const count=results.filter(p=>id==='all'||p.category===id).length;
   return `<button data-filter="${id}" data-cat="${id}" aria-pressed="${category===id}">${id==='all'?'':'<span class="dot"></span>'}${id==='ai'?'AI 보안 · 딜리버리':label}<small>${count}</small></button>`
 }).join('');
 $('filters').scrollLeft=oldScroll;
 showAIOverview(!favorites&&category==='ai'&&!tokens.length);
 const filtered=results.filter(p=>category==='all'||p.category===category);
 const cmp=(a,b)=>a.name.localeCompare(b.name,'en');
 if($('sort').value==='standard'&&tokens.some(t=>['pqc','양자','양자내성','양자내성암호','mlkem','x25519mlkem768'].includes(t)))filtered.sort((a,b)=>Number(b.id==='pqc')-Number(a.id==='pqc'));
 if($('sort').value==='name')filtered.sort(cmp);
 if($('sort').value==='family')filtered.sort((a,b)=>Object.keys(families).indexOf(a.category)-Object.keys(families).indexOf(b.category)||cmp(a,b));
 const title=favorites?'저장한 솔루션':tokens.length?`‘${esc(query.trim())}’ 검색 결과`:category==='all'?'전체 솔루션':families[category];
 $('results').hidden=!caseResults.hidden&&!filtered.length;
 if(!caseResults.hidden)caseResults.insertAdjacentHTML('afterbegin','<strong>'+(favorites?'저장한 가이드 및 도구':'문서 및 관련 링크')+' · '+caseResults.children.length+'</strong>');
 $('heading').innerHTML=title+`<span>${filtered.length}</span>`;
 $('xc-intro').hidden=favorites||!(category==='xc'||(tokens.length&&['xc','f5xc','distributedcloud'].includes(norm(query))));
 $('clear').hidden=!query;$('key').hidden=!!query;
 $('products').className='products '+view;
 $('products').innerHTML=filtered.slice(0,limit).map(card).join('')||(caseResults.hidden?empty(favorites&&!saved.length):'');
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
 dialog.innerHTML=`<div class="d-top"><span class="family"><span class="dot"></span>${p.slug?'도입 시나리오':families[p.category]}</span>
 <button class="d-print" data-action="print" aria-label="인쇄 또는 PDF 저장" title="인쇄 또는 PDF 저장">${icon('print')}<span>인쇄 / PDF</span></button>
 ${p===overview||p.slug?'':saveBtn(p)}<button class="circle" data-action="close" aria-label="닫기" autofocus>${icon('x')}</button></div>
 ${Brochure.body(p)}
 <div class="actions"><button class="btn" data-action="copy" aria-label="링크 복사">${icon('link')}<span>링크 복사</span></button>
 ${p===overview||p.slug?'':`<button class="btn" data-compare="${p.id}">비교 추가</button>`}${source(p)}</div>`;
 dialog.showModal();dialog.scrollTop=0;
 if(mode>0&&p.brochure.modes[mode])Brochure.setMode(p,mode);
 updateCounts();
 document.title=p.name+' | F5 Solution Hub';
}
// A normal-flow copy avoids clipping a scrollable top-layer dialog when printing.
window.addEventListener('beforeprint',()=>{
 const dialog=$('detail');
 if(!dialog.open||$('print-sheet'))return;
 const p=readers.get(dialog.dataset.product);
 const sheet=document.createElement('article');
 sheet.id='print-sheet';sheet.dataset.cat=p.category;sheet.dataset.product=p.id;
 sheet.innerHTML=Brochure.body(p,true).replace(' id="detail-title"','');
 document.body.append(sheet);
});
window.addEventListener('afterprint',()=>$('print-sheet')?.remove());
function intro(title,desc){return `<div class="intro"><a class="back" href="#explore">${icon('back')} 솔루션 탐색</a><h1>${title}</h1><p>${desc}</p></div>`}
// Summaries and scenario details use the same reviewed claims and edition-specific sources.
function findings(s,includeNotes=false){
 let todo=0;
 return (s.reviews||[]).map(({name,status,body,refs,groups})=>{
   const flag=status==='확인'?'':s.flags[todo++];
   const dates=groups?`<div class="life-grid"><div><span>iSeries 모델</span><span>SW 지원 종료</span><span>기술지원 종료</span></div>${groups.map(([sw,tech,names])=>`<div><span>${esc(names)}</span><span>${sw}</span><span>${tech}</span></div>`).join('')}</div>`:'';
   return `<div class="review-record"><h4><span class="status ${flag?'conditional':''}">${esc(status)}</span>${esc(name)}</h4><p>${esc(body)}</p>${dates}
    ${includeNotes&&flag?`<p class="case-flag">${esc(flag)}</p>`:''}
    <div class="review-sources">${refs.map(([label,url])=>`<a target="_blank" rel="noopener" href="${esc(url)}">${esc(label)} ${icon('outside')}</a>`).join('')}</div>
   </div>`;
 }).join('');
}

function cases(){
 const main=scenarios.filter(s=>s.code);
 const reviewed=main.filter(s=>s.reviews?.length);
 const checks=reviewed.flatMap(s=>s.reviews);
 const statuses=['확인','조건부','일정 미확정'].map(state=>state+' '+checks.filter(entry=>entry.status===state).length+'건').join(' · ');
 const cards=scenarios.map((s,i)=>{
   const g=s.guide;
   const links=g.brochure.modes.map(([title],n)=>`<a href="${guideURL(g,n)}"><strong>${esc(title)}</strong><span>${esc(g.captions[n])}</span>${icon('arrow')}</a>`).join('');
   const canCompare=s.steps.length>1&&s.steps.length<=3&&s.steps.every(([id])=>id);
   const params=norm([s.code,s.sector,s.title,s.goal,...g.tags,...s.steps.map(([id,,name])=>name||byId.get(id).name)].join(' '));
   return `<article class="scenario scenario-guide" data-case="${g.slug}" data-index="${esc(params)}">
     <div class="kicker">${esc(s.code||'별도 사례')}　${esc(s.sector)}</div>
     <h2><a href="${guideURL(g)}">${esc(s.title)}</a></h2><p>${esc(s.goal)}</p>
     <div class="case-paths">${links}</div>
     <p class="tip"><b>검토 포인트</b>${esc(s.note)}</p>
     <div class="case-buttons"><a class="btn dark" href="${guideURL(g)}">개념도 보기 ${icon('arrow')}</a>
       ${canCompare?`<button class="btn" data-scenario="${i}">구성 솔루션 비교 ${icon('arrow')}</button>`:''}
       ${s.flags?.length?`<span class="review-count">확인 필요 ${s.flags.length}건</span>`:''}
     </div>
    </article>`;
 });
 const jumps=main.map(s=>`<option value="${s.slug}">${s.code}　${esc(s.title)}</option>`).join('');
 const review=reviewed.map(s=>`<section><a href="${guideURL(s.guide)}">${s.code}　${esc(s.title)}</a>${findings(s,true)}</section>`).join('');
 const rows=main.map(s=>`<tr><th scope="row"><a href="${guideURL(s.guide)}">${s.code}　${esc(s.title)}</a></th><td>${esc(s.sector.split(' · ')[0])}</td><td>${s.steps.filter(v=>v[2]!=='서버 구간').map(v=>esc(v[2])).join('<br>')}</td><td>${esc(s.trigger)}</td></tr>`).join('');
 $('page').innerHTML=intro('F5 제품 도입 시나리오','업무별 요구사항에 맞춰 조합한 가상 설계 예시입니다.　기준일 2026-12-24')+
   `<div class="case-tools">
    <select id="case-picker" aria-label="시나리오 바로 열기"><option value="">19개 시나리오 바로 열기</option>${jumps}</select>
    <input type="search" id="case-filter" placeholder="산업·제품·업무 검색" aria-label="도입 사례 검색">
    <button class="btn" data-jump="case-review">공식 자료 대조 결과</button><button class="btn dark" data-jump="case-table">19개 비교표</button>
    <a class="btn case-download" href="./F5_Adoption_Scenarios_20261224.pdf" download="F5_Adoption_Scenarios_20261224.pdf" aria-label="도입 시나리오 통합 PDF 다운로드, 26쪽">통합 PDF · 26쪽 ${icon('arrow')}</a>
   </div>
   <p id="case-empty" hidden>일치하는 사례가 없습니다. 다른 검색어를 입력해 주세요.</p>
   <div class="case-grid">${cards.join('')}</div>
   <details id="case-review" class="case-index"><summary>공식 자료 대조 결과　${checks.length}건</summary><p>${statuses}　·　2026-12-24 기준</p>${review}</details>
   <details id="case-table" class="case-index"><summary>도입 시나리오 비교표　19개</summary>
     <div class="case-scroll" tabindex="0" role="region" aria-label="산업과 도입 계기별 솔루션 비교"><table><thead><tr><th>시나리오</th><th>산업·분야</th><th>솔루션</th><th>도입 계기</th></tr></thead><tbody>${rows}</tbody></table></div>
   </details>`;
 $('case-picker').onchange=e=>{if(e.target.value)location.hash='#cases/'+e.target.value};
 $('case-filter').oninput=e=>{
   const terms=e.target.value.trim().split(/\s+/).map(norm);
   const list=all('[data-case]');
   list.forEach(card=>card.hidden=!terms.every(term=>card.dataset.index.includes(term)));
   $('case-empty').hidden=list.some(card=>!card.hidden);
 };
 all('[data-jump]').forEach(button=>button.onclick=()=>{
   const section=$(button.dataset.jump);
   section.open=true;
   section.querySelector('summary').focus({preventScroll:true});
   section.scrollIntoView({block:'start'});
 });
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
  ['도입 전 확인',p=>esc(p.check)],['기술적 제약',p=>esc(p.limit)],
  ['PoC 검증',p=>esc(p.verify)],['성공 기준',p=>esc(p.success)],['출처',source]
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
const adspView=$('adsp-view');
const adspZoom=$('adsp-zoom');
const adspViewport=$('adsp-viewport');
function zoomWheel(zoom){
 adspViewport.classList.toggle('zoomed',zoom);
 adspZoom.setAttribute('aria-pressed',String(zoom));
 adspZoom.querySelector('span').textContent=zoom?'맞춤':'확대';
 adspViewport.scrollLeft=(adspViewport.scrollWidth-adspViewport.clientWidth)/2;
 adspViewport.scrollTop=(adspViewport.scrollHeight-adspViewport.clientHeight)/2;
}
$('adsp-preview').onclick=()=>{adspView.showModal();zoomWheel(false)};
adspZoom.onclick=()=>zoomWheel(!adspViewport.classList.contains('zoomed'));
$('adsp-close').onclick=()=>adspView.close();
adspView.addEventListener('click',e=>{
 if(e.target!==adspView)return;
 const box=adspView.getBoundingClientRect();
 if(e.clientX<box.left||e.clientX>box.right||e.clientY<box.top||e.clientY>box.bottom)adspView.close();
});

// XC subscription comparison
// One directory for the navigation, document search and guide bookmarks.
const hubGroups=[
 ['guides','기술 가이드',[
 ['기초 개념',[
 ['api-intro','API란?','요청과 응답으로 이해하는 API','code','intro-nav','api-intro-template'],
 ['owasp','OWASP API Top 10','주요 위협과 방어 방법','shield','ow-nav','owasp-template']]],
 ['아키텍처 및 구축',[
 ['re-ce','RE·CE 구축 방안','환경별 배포 구조와 선택 기준','network','','edge-template'],
 ['re-ce/ce-discovery','CE 단독 API Discovery','인라인 구축과 검증 절차','layers','','ce-discovery-template'],
 ['re-ce/ce-oob','CE Out-of-Band','복제 트래픽 분석 · Early Access','activity','','ce-oob-template']]],
 ['보안 및 운영',[
 ['api-ops','API 운영 가이드','Local Edition 자산 관리와 명세 갱신','file','ops-nav','ops-template']]]]],
 ['comparisons','솔루션 비교',[
 ['패키지와 제품',[
 ['xc-packages','XC 패키지 비교','Essentials와 Enterprise 제공 범위','cloud'],
 ['compare','직접 비교','원하는 솔루션 최대 3개 비교','compare']]],
 ['보안 기능',[
 ['api-compare','API 보안 비교','XC · Local Edition · Akamai','shield','vs-nav','api-compare-template'],
 ['compare/awaf,xc-waf,nginx-waf','WAF 제품 비교','Advanced WAF · XC · NGINX','layers'],
 ['compare/local-api,xc-api-security','F5 API Security 비교','Local Edition과 XC 기능 대조','grid']]]]],
 ['tools','엔지니어 도구',[
 ['구축 및 점검',[
 ['traffic','트래픽 시뮬레이터','BIG-IP 패킷 흐름과 장애 실습','network'],
 ['ssl-lab','SSL Decryption Lab','TLS 복호화 · Wireshark 실습','lock'],
 ['cert','인증서 분석기','TLS 만료일 · SAN · 갱신 일정','lock'],
 ['tmsh','TMSH 명령어 사전','BIG-IP 초기 구축 단계별 설정','terminal']]],
 ['운영 관리',[
 ['https://raonl.github.io/f5-lifecycle-pages/','Lifecycle Tracker','제품별 지원 종료 일정','activity'],
 ['https://raonl.github.io/f5-security-pages/','Security Tracker','CVE 및 보안 취약점 추적','lock']]],
 ['설계 및 견적',[
 ['hardware','장비 간단 스펙','rSeries 사양과 성능 비교','server'],
 ['https://raonl.github.io/RFQ/','RFQ 장비 선정','요구 조건에 맞는 장비 찾기','target']]]]]
];
const hubDocs=[],hubNav=$('hubNav'),hubSmall=matchMedia('(max-width:1090px)');
function hubGroup([id,label,cols]){
 return `<div class="hubGroup"><button type="button" aria-expanded="false" aria-controls="panel-${id}" id="open-${id}"><span class="hubLabel">${label}</span>${id==='comparisons'?'<span class="badge" id="compare-count" hidden></span>':''}${icon('down')}</button><div hidden class="hubPanel" id="panel-${id}" style="--cols:${cols.length}">${cols.map(([name,links])=>`<div><strong>${name}</strong>${links.map(([url,title,desc,img,cls='',tpl])=>{
 const out=url.startsWith('https:'),href=out?url:'#'+url;
 const badge=['ssl-lab','traffic','cert','tmsh','xc-packages'].includes(url)?'NEW':url==='api-compare'?'UPDATE':'';
 const chapters=tpl?Array.from($(tpl).content.querySelectorAll('[data-chapter]'),(node,i)=>({
 href:href+(i?'/'+node.dataset.chapter:''),title:node.dataset.label,body:norm(node.innerText||node.textContent)
 })):[];
 hubDocs.push({id,label,url,href,title,desc,out,chapters});
 return `<a class="${cls}" href="${href}" ${out?'target="_blank" rel="noopener"':''}>${icon(img)}<span><b>${title}${out?icon('outside'):''}${badge&&Date.now()<Date.UTC(2027,0,31)?'<em>'+badge+'</em>':''}</b><small>${desc}</small></span></a>`;
 }).join('')}</div>`).join('')}</div></div>`;
}
hubNav.innerHTML='<a data-page="explore" href="#explore"><span class="hubLabel">솔루션 탐색</span></a>'+hubGroup(hubGroups[0])+hubGroup(hubGroups[1])+'<a data-page="cases" href="#cases"><span class="hubLabel">도입 시나리오</span></a>'+hubGroup(hubGroups[2]);
const hubStored=read('guides',[]);
let hubSaved=Array.isArray(hubStored)?[...new Set(hubStored.filter(k=>hubDocs.some(d=>!d.out&&d.url===k)))]:[];
let hubTimer,hubClicked;
function hubPanel(group){
 clearTimeout(hubTimer);
 if(group!==hubClicked)hubClicked=null;
 for(const g of hubNav.querySelectorAll('.hubGroup')){
   const open=g===group;
   g.firstElementChild.setAttribute('aria-expanded',String(open));
   g.lastElementChild.hidden=!open;
 }
}
function hubClose(){
 hubPanel(null);hubNav.classList.remove('shown');$('hubToggle').setAttribute('aria-expanded','false');
}
$('hubToggle').onclick=()=>{
 if(hubNav.classList.contains('shown'))hubClose();
 else{hubNav.classList.add('shown');$('hubToggle').setAttribute('aria-expanded','true');hubNav.querySelector('a').focus({preventScroll:true})}
};
for(const g of hubNav.querySelectorAll('.hubGroup')){
 const button=g.firstElementChild;
 g.onpointerenter=e=>{if(!hubSmall.matches&&e.pointerType==='mouse'){clearTimeout(hubTimer);hubTimer=setTimeout(()=>hubPanel(g),140)}};
 g.onpointerleave=()=>{if(!hubSmall.matches){clearTimeout(hubTimer);hubTimer=setTimeout(()=>hubPanel(null),260)}};
 button.onclick=e=>{const hide=!g.lastElementChild.hidden&&(hubClicked===g||hubSmall.matches||!e.detail);hubPanel(hide?null:g);hubClicked=hide?null:g};
 button.onkeydown=e=>{if(e.key==='ArrowDown'){e.preventDefault();hubPanel(g);g.querySelector('a').focus()}};
}
hubNav.addEventListener('click',e=>{if(e.target.closest('a'))hubClose()});
hubNav.addEventListener('focusout',e=>{if(e.relatedTarget&&!hubNav.contains(e.relatedTarget)&&e.relatedTarget!==$('hubToggle'))hubClose()});
document.addEventListener('pointerdown',e=>{if(!hubNav.contains(e.target)&&!$('hubToggle').contains(e.target))hubClose()});
document.addEventListener('keydown',e=>{
 if(e.key==='Escape'){
 const active=hubNav.querySelector('[aria-expanded="true"]');
 if(active){hubPanel(null);active.focus()}else if(hubNav.classList.contains('shown')){hubClose();$('hubToggle').focus()}
 }
});
hubSmall.addEventListener('change',hubClose);
function hubTrail(){
 hubClose();
 const key=location.hash.slice(1),bar=$('hubTrail');
 const doc=hubDocs.find(d=>d.url===key)||hubDocs.find(d=>d.url.includes('/')&&key.startsWith(d.url+'/'))||hubDocs.find(d=>d.url===page);
 for(const b of hubNav.querySelectorAll('button'))b.classList.toggle('active',b.id==='open-'+doc?.id);
 for(const a of hubNav.querySelectorAll('.hubPanel a'))a.classList.toggle('active',a.getAttribute('href')===doc?.href);
 bar.hidden=page==='explore';
 if(bar.hidden){bar.replaceChildren();return}
 const name=doc?.title||(page==='saved'?'저장함':'도입 시나리오');
 const sub=doc?.chapters.find(c=>c.href===location.hash&&c.href!==doc.href);
 bar.innerHTML='<div><a href="#explore">홈</a>'+(doc?' / <button id="hubParent">'+doc.label+'</button>':'')+' / '+(sub?'<a href="'+doc.href+'">'+name+'</a> / '+esc(sub.title):name)+'</div>';
 if(!doc)return;
 $('hubParent').onclick=()=>{if(hubSmall.matches&&!hubNav.classList.contains('shown'))$('hubToggle').click();const b=$('open-'+doc.id);hubPanel(b.parentElement);b.focus()};
 if(page==='compare'||page==='hardware')return;
 const b=document.createElement('button');b.className='hubSave';
 const sync=()=>{const on=hubSaved.includes(doc.url);b.setAttribute('aria-pressed',String(on));b.innerHTML=icon('bookmark')+(on?'저장됨':page==='ssl-lab'||page==='traffic'||page==='cert'||page==='tmsh'?'도구 저장':'가이드 저장')};
 b.onclick=()=>{hubSaved=hubSaved.includes(doc.url)?hubSaved.filter(x=>x!==doc.url):[...hubSaved,doc.url];if(!write('guides',hubSaved))notify('이 창에서만 유지됩니다.');sync();updateCounts()};
 bar.append(b);sync();
}
function hubMatches(box,tokens,favorites){
 if(!favorites&&!tokens.length)return;
 for(const d of hubDocs){
   if(favorites&&!hubSaved.includes(d.url))continue;
   const base=norm(d.title+d.desc+d.label+(d.url==='ssl-lab'?' SSL 디크립션 패킷 캡처 복호화 tcpdump Wireshark Bridging TLS':d.url==='traffic'?' 트래픽 시뮬레이터 traffic simulator LTM SNAT Automap One-arm Two-arm inline TLS HA 패킷 절체 비대칭 라우팅':d.url==='cert'?' 인증서 유효기간 단축 분석 PEM DER CER CRT 47일 SSL X509 ACME 도메인 갱신':d.url==='tmsh'?' CLI 티엠쉘 초기구축 컨피그 configuration config DNS NTP route VS VLAN 관리 IP self pool virtual server SNAT UCS 백업 설정 저장':'')+(d.url==='xc-packages'?' 월 요청량 CDN GSLB DNS WAF JWT 민감정보 스키마 검증 API Testing API Discovery DDoS 컴플라이언스 로그':''));
   const match=tokens.every(t=>base.includes(t));
   const section=!match&&d.chapters.find(c=>tokens.every(t=>base.includes(t)||c.body.includes(t)));
   if(!match&&!section)continue;
   const href=section?.href||d.href;
   if(Array.from(box.querySelectorAll('a')).some(a=>a.getAttribute('href')===d.href||a.getAttribute('href')===href))continue;
   box.insertAdjacentHTML('beforeend',`<a href="${href}" ${d.out?'target="_blank" rel="noopener"':''}><span>${d.label}</span><b>${d.title}${section?' · '+esc(section.title):''}</b>${icon(d.out?'outside':'arrow')}</a>`);
   box.hidden=false;
 }
}

function hubSearch(){
 hubClose();
 const focus=()=>{$('q').focus();$('q').scrollIntoView({block:'center'})};
 if(page==='explore')focus();
 else{window.addEventListener('hashchange',focus,{once:true});location.hash='explore'}
}
$('hubSearch').onclick=hubSearch;
function xcPackages(){
 const groups=[
 ['서비스 구성과 월 기본 제공량',[
 ['HTTP LB · Public / Distributed','1개','4개'],
 ['LB당 FQDN 등록¹','최대 32개'],
 ['L3/L4 DDoS 방어','플랫폼 공통'],
 ['L7 DDoS 방어 및 WAF','포함'],
 ['월 요청량','3,000만 건'],
 ['CDN 전송량','5 TB','15 TB'],
 ['권한 DNS 영역 (Primary / Secondary)','5개','10개'],
 ['DNS 로드 밸런서 (GSLB)','5개','10개'],
 ['웹 앱 취약점 진단 (WAS)','3개 앱'],
 ['HTTP/DNS 모니터링','50만 회'],
 ['월 로그 제공량','100만 건','5,000만 건']]],
 ['API 보안',[
 ['API 접근제어 및 호출 제한','포함'],['JWT 검증','포함'],['OpenAPI 명세 업로드','포함'],['API 인벤토리 및 그룹 관리','포함'],
 ['트래픽 기반 API Discovery 및 Shadow API 식별'],['코드 기반 API Discovery'],['명세 기반 검증 (Schema Validation)'],['민감정보 탐지 및 마스킹'],['API 위협 표면 탐지','별도 옵션','포함'],['API 테스트'],['컴플라이언스 리포트']]],
 ['고급 보안',[['악성 사용자 탐지 및 차단'],['위험도 기반 대응'],['악성코드 방어'],['클라이언트 측 보호 (Client-Side Defense)']]]
 ];
 document.title='XC 패키지 비교 | F5 Solution Hub';
 $('page').innerHTML=`<article id="xcpack"><style>
 #xcpack{max-width:1040px;margin:auto;padding:28px 0 64px;line-height:1.65}
 #xcpack h1{font-size:clamp(23px,3vw,36px);line-height:1.3;margin:12px 0}
 #xcpack h2{font-size:20px;margin:26px 0 10px}
 #xcpack table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:clamp(12px,2vw,15px);color:#172f48;background:white}
 #xcpack :is(td,th){padding:10px 6px;text-align:center;border-bottom:1px solid #dae4ee;overflow-wrap:anywhere;word-break:keep-all}
 #xcpack tr>:first-child{text-align:left;width:46%;padding-left:12px}
 #xcpack thead th{background:#183853;color:#fff;font-weight:750;position:static}
 #xcpack tr.diff td:last-child{background:#def6ee;color:#00644e;font-weight:700}
 #xcpack aside{background:#edf4fb;color:#173452;padding:16px;border-radius:10px;margin:20px 0}
 #xcpack a{text-decoration:underline;text-underline-offset:3px}
 #xcpack button{background:#173452;color:white;border-radius:8px;padding:9px 15px;cursor:pointer}
 #xcpack p{margin:14px 0}
 @media print{#xcpack button{display:none}#xcpack table{font-size:10pt}#xcpack :is(td,th){padding:4px}#xcpack thead th{color:#000;background:#fff;border-block:1.5px solid #183853}#xcpack tr,#xcpack aside{break-inside:avoid}#xcpack h2{break-after:avoid}}
 </style><a href="#explore">← 솔루션 탐색</a>
 <h1>F5 Distributed Cloud Services 패키지 비교표</h1>
 <p>Essentials와 Enterprise 모두 연간 구독으로 월 3,000만 건의 요청을 기본 제공합니다.</p>
 <aside><strong>Essentials</strong> · 웹 방화벽과 API 접근제어, 호출 제한이 필요할 때 적합합니다.<br>
 <strong>Enterprise</strong> · 미등록 API를 찾거나 요청을 명세와 대조하고 민감정보 노출을 확인할 때 권장합니다.</aside>
 <button type="button">인쇄 / PDF 저장</button>
 ${groups.map(([name,rows],i)=>`<section><h2 id="xp${i}">${name}</h2><table aria-labelledby="xp${i}"><thead><tr><th scope="col">항목</th><th scope="col">Essentials</th><th scope="col">Enterprise</th></tr></thead><tbody>${rows.map(([label,a,b])=>`<tr class="${!a||b?'diff':''}"><th scope="row">${label}</th><td>${a||'기본 미포함'}</td><td>${b||a||'포함'}</td></tr>`).join('')}</tbody></table>${i===0?'<p><small>¹ LB당 32개는 구성 예시의 설계 기준입니다. 실제 도메인 한도와 외부 로그 전송 조건은 계약 및 서비스 설정을 확인하세요. 기본 제공량 초과 시 추가 비용이 발생할 수 있습니다.</small></p>':''}</section>`).join('')}
 <p>명세 업로드는 두 패키지 모두 지원합니다. 실제 API 요청과 응답이 명세에 맞는지 검증하는 기능은 Enterprise에 포함됩니다.</p>
 <a href="#api-compare">API 보안 제품 비교</a> · <a href="#re-ce">RE·CE 구축 방안</a>
 <p>F5 공식 자료　<a href="https://docs.f5.com/distributed-cloud/purchase-bill/billing-faqs/">과금 및 기본 제공량</a> · <a href="https://www.f5.com/products/get-f5/compare">패키지별 기능</a></p></article>`;
 $('xcpack').querySelector('button').onclick=()=>window.print();
}

function route(){
 if(adspView.open)adspView.close();
 if($('map-viewer').open)$('map-viewer').close();
 const [path,params,scenario] = location.hash.slice(1).split('/');
 if(path==='main'&&$('detail').open){resetToast();$('detail').close()}
 if(path==='main')return;
 if(path==='cases'&&params){
   const useCase=examples.find(s=>s.slug===params);
   if(useCase){
     if(!fromDialog)referrer='#cases';
     openDetail(useCase.guide,Number(scenario)-1);return;
   }
 }
 if(path==='product'&&byId.has(params)){
   if(!$('products').children.length && page==='explore'){
     document.querySelector('[data-page="explore"]').setAttribute('aria-current','page');catalog();
   }
   openDetail(byId.get(params),Number(scenario)-1);return;
 }
 const closing=$('detail').open;
 if(closing){resetToast();$('detail').close();fromDialog=false}
 page=['ssl-lab','traffic','cert','tmsh','xc-packages','cases','saved','compare','hardware','re-ce','owasp','api-ops','api-intro','api-compare'].includes(path)?path:'explore';
 if(page==='compare'&&params&&!closing){
   chosen=validIds(params.split(',')).slice(0,3);write('compare',chosen);
 }
 if(page==='compare')syncCompareURL();
 document.title=({explore:'F5 솔루션 가이드',cases:'도입 시나리오',hardware:'장비 간단 스펙','re-ce':'RE·CE 구축 방안',saved:'저장함',compare:'솔루션 비교'})[page]+' | F5 Solution Hub';
 const browsing=page==='explore'||page==='saved';
 $('hero').hidden=page!=='explore';$('catalog').hidden=!browsing;$('page').hidden=browsing;
 all('[data-page]').forEach(el=>el.dataset.page===page?el.setAttribute('aria-current','page'):el.removeAttribute('aria-current'));
 if(!closing){category='all';limit=12;query='';$('q').value='';$('filters').scrollLeft=0}
 const aiPage=path==='ai-overview'||path==='ai-delivery';
 if(aiPage){
   category='ai';query='';$('q').value='';
   if(path==='ai-delivery'){
     if(!closing)expandDelivery(true);
     highlightDelivery(params,scenario);
   }else{
     if(!closing)expandAI(true);
     highlightAI(/^[1-4]$/.test(params)?params:'');
   }
 }
 if(page==='ssl-lab')sslLab();else if(page==='traffic')trafficLab(params==='lab'?sslContext?.params:params);else if(page==='cert'||page==='tmsh')engineeringTool(page);else if(page==='xc-packages')xcPackages();else if(browsing)catalog();else if(page==='cases')cases();else if(page==='hardware')equipment(params,scenario);else if(page==='api-intro'||page==='api-compare')edgeGuide(params,scenario,false,false,page);else if(page==='api-ops')edgeGuide(params,scenario,false,true);else if(page==='owasp')edgeGuide(params,scenario,true);else if(page==='re-ce')edgeGuide(params,scenario);else compare();
 updateCounts();
 hubTrail();
 if(!closing&&aiPage){
   if(path==='ai-delivery')(storage.hidden?dlMap:storage).scrollIntoView({block:'start'});
   else{
     $('filter-row').scrollIntoView({block:'start'});
     document.querySelector('[data-filter="ai"]').scrollIntoView({block:'nearest',inline:'nearest'});
   }
 }else if(!closing)window.scrollTo(0,0);
 if(closing && referrerEl){
   const target=referrerEl.getClientRects().length?referrerEl:all(guideSelector).find(el=>el.href===referrerEl.href && el.getClientRects().length);
   target?.focus({preventScroll:true});
 }
}
let referrerEl;
function search(s){query=s;if($('q').value!==s)$('q').value=s;category='all';$('filters').scrollLeft=0;limit=12;catalog()}
function jump(){ if(!$('case-results').hidden){$('case-results').scrollIntoView({block:'center'});return} $('filter-row').scrollIntoView({block:'start'});$('heading').focus({preventScroll:true}) }
async function copy(url){
 try{await navigator.clipboard.writeText(url);notify('링크를 복사했습니다.')}
 catch{prompt('링크를 복사하세요.',url)}
}
// A step can be selected from the drawing or the list. Never alter the print copy.
document.addEventListener('click',e=>{
 const hit=e.target.closest('dialog .blueprint [data-flow],dialog .blueprint [data-step]');
 if(hit){
   const panel=hit.closest('.blueprint'),key=hit.dataset.step||hit.dataset.flow;
   const buttons=Array.from(panel.querySelectorAll('[data-step]'));
   const item=buttons.find(x=>x.dataset.step===key);
   if(!item)return;
   const on=item.getAttribute('aria-pressed')!=='true';
   panel.classList.toggle('has-focus',on);
   buttons.forEach(b=>b.setAttribute('aria-pressed',String(on&&b===item)));
   panel.querySelectorAll('[data-flow]').forEach(g=>g.classList.toggle('chosen',on&&g.dataset.flow===key));
   if(on&&hit.dataset.flow&&panel.closest('#map-viewer'))item.scrollIntoView({block:'nearest'});
   return;
 }
 const el=e.target.closest('a,button');if(!el)return;
 if(el.matches(guideSelector)&&!el.target){referrer=location.hash||'#explore';referrerEl=el;fromDialog=true}
 if(el.matches('a[href="#explore"]')&&page==='explore'&&!$('detail').open){e.preventDefault();search('');window.scrollTo(0,0)}
 const d=el.dataset;
 if(d.mode!==undefined){
   const product=readers.get($('detail').dataset.product), i=Number(d.mode);
   Brochure.setMode(product,i);
   history.replaceState(null,'',guideURL(product,i));
 }
 if(d.zoom!==undefined)Brochure.zoom(Number(d.zoom));
 if(d.filter){
   category=d.filter;limit=12;
   if(category==='ai'&&page==='explore'&&!query.trim()){
     expandAI(true);highlightAI('');
     expandDelivery(true);highlightDelivery('');
     history.replaceState(null,'',aiMapHash(''));
   }
   catalog();
   const active=document.querySelector('[data-filter][aria-pressed=true]');
   active.focus({preventScroll:true});
   if(!aiMap.hidden)$('filter-row').scrollIntoView({block:'start'});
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
   case 'dl-copy':copy(location.href.split('#')[0]+deliveryHash());break;
   case 'ai-copy':copy(location.href.split('#')[0]+aiMapHash(aiMap.querySelector('[data-ai-zone][aria-pressed=true]')?.dataset.aiZone));break;
   case 'copy':copy(location.href);break;
   case 'share':copy(location.href.split('#')[0]+'#compare/'+chosen.join(','));break;
   case 'clear':chosen=[];write('compare',[]);syncCompareURL();compare();break;
   case 'open-map':Brochure.openMap(readers.get($('detail').dataset.product));break;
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
 if(e.key==='/'&&!e.ctrlKey&&!e.metaKey&&!e.altKey&&!e.target.closest('input,textarea,select,[contenteditable]')&&!$('detail').open&&!adspView.open&&document.activeElement!==$('q')){
   e.preventDefault();hubSearch()
 }
});
window.addEventListener('hashchange',route);
route();
