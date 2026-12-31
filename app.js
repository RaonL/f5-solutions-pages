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
   sslo:alt?describe('사내 단말이 복호화 예외에 해당하는 사이트에 접속합니다.',
     'SSLO가 IPS와 DLP를 거치지 않고 암호화된 요청을 전달합니다.',
     '웹 서버가 클라이언트와 맺은 TLS 연결로 응답합니다.',
     'SSLO가 응답을 복호화하지 않고 단말로 전달합니다.'):
     describe('SSLO가 정책에 따라 연결을 복호화하고 검사 체인을 선택합니다.',
       'SSLO가 평문 요청을 첫 번째 서비스인 IPS에 보냅니다.',
       'IPS가 검사를 통과한 트래픽을 SSLO에 돌려줍니다.',
       'SSLO가 다음 서비스인 DLP에 검사할 내용을 보냅니다.',
       'DLP가 정보 유출 정책을 확인한 뒤 허용한 요청을 돌려줍니다.',
       'SSLO가 외부 서버와 맺은 TLS 연결로 요청을 보냅니다.',
       '외부 웹 서버가 암호화된 응답을 SSLO에 보냅니다.',
       '이 예시에서는 응답도 검사한 뒤 단말 쪽 TLS 연결로 돌려줍니다.'),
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
 function draw(p,i,compact=false){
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
   else if(id==='sslo')sslo();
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
 function frame(p,i,large=false){
   const {html,steps}=visual(p,i,'scene');
   return `<div class="blueprint" data-mode-id="${i}">
    <div class="blueprint-head">${modeBar(p,i)}${large?'':`<button class="show-map" data-action="open-map" aria-label="개념도 크게 보기"><svg viewBox="0 0 24 24" width="17" height="17" aria-hidden="true">${glyph(12,12,'expand',22)}</svg>크게 보기</button>`}</div>
    <div class="map-window"><div class="map-graphics">${html}</div></div>

    <div class="map-note" aria-live="polite">${note(p,i)}</div>
    <section class="b-sequence" aria-label="시나리오별 처리 순서">${sequence(p,i,steps)}</section>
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
 $('tray').hidden=!chosen.length||page==='compare'||page==='cases'||page==='hardware'||page==='re-ce'||page==='owasp'||page==='api-ops'||page==='api-intro'||page==='api-compare'||page==='xc-packages';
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
 if(!caseResults.hidden)caseResults.insertAdjacentHTML('afterbegin','<strong>'+(favorites?'저장한 가이드':'문서 및 관련 링크')+' · '+caseResults.children.length+'</strong>');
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
 const badge=url==='xc-packages'?'NEW':url==='api-compare'?'UPDATE':'';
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
 const sync=()=>{const on=hubSaved.includes(doc.url);b.setAttribute('aria-pressed',String(on));b.innerHTML=icon('bookmark')+(on?'저장됨':'가이드 저장')};
 b.onclick=()=>{hubSaved=hubSaved.includes(doc.url)?hubSaved.filter(x=>x!==doc.url):[...hubSaved,doc.url];if(!write('guides',hubSaved))notify('이 창에서만 유지됩니다.');sync();updateCounts()};
 bar.append(b);sync();
}
function hubMatches(box,tokens,favorites){
 if(!favorites&&!tokens.length)return;
 for(const d of hubDocs){
   if(favorites&&!hubSaved.includes(d.url))continue;
   const base=norm(d.title+d.desc+d.label+(d.url==='xc-packages'?' 월 요청량 CDN GSLB DNS WAF JWT 민감정보 스키마 검증 API Testing API Discovery DDoS 컴플라이언스 로그':''));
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
 page=['xc-packages','cases','saved','compare','hardware','re-ce','owasp','api-ops','api-intro','api-compare'].includes(path)?path:'explore';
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
 if(page==='xc-packages')xcPackages();else if(browsing)catalog();else if(page==='cases')cases();else if(page==='hardware')equipment(params,scenario);else if(page==='api-intro'||page==='api-compare')edgeGuide(params,scenario,false,false,page);else if(page==='api-ops')edgeGuide(params,scenario,false,true);else if(page==='owasp')edgeGuide(params,scenario,true);else if(page==='re-ce')edgeGuide(params,scenario);else compare();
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
