---
name: security-sbom
description: 어떤 프로젝트든 납품 · 배포 전 보안 점검 한 벌 — ① 소스코드 자체 점검(언어를 보고 semgrep 규칙 묶음 · Python 은 bandit 도, 필요하면 행안부 소프트웨어 보안약점 47개 항목 대응표) ② 취약점 조치(컨테이너 이미지 또는 소스 폴더를 docker scout 전 등급으로 재고 → 꾸러미별 "고친 판 있음 / not fixed" 가르기 → 고친 가장 작은 판으로 올림 · 안 쓰는 꾸러미 빼기 → 같은 날 같은 DB 로 전 → 후 표) ③ SBOM 추출(CycloneDX 1.5 + SPDX, CycloneDX 공식 스키마 '정상' 이 되게 정리 · 검사 · 색인 · 지문) ④ 동적 점검 · 모의해킹(ZAP + 사용자 둘로 인가 시험 · 자주 나오는 결함 패턴과 조치 · 34항목 점검표) ⑤ 자체 점검 결과서 · 동적 점검 결과서 · 조치 불가 건 발현 조건 · 확약서. Python · JS/TS · Java/Kotlin · Go · C# · Rust 등과 서버 이미지 · 라이브러리 · 데스크톱 앱 모두. 고객사 보안 담당이 "소스 취약점 0건 확인", "오픈소스 SBOM 제출", "취약점 보완 확약서" 를 요구하거나, "보안 취약점 점검", "취약점 조치", "SBOM 뽑아줘", "CycloneDX", "SPDX", "자체 점검 결과서", "확약서", "docker scout", "이미지 취약점 줄이기", "모의해킹", "동적 점검", "DAST", "ZAP", "인가 점검", "/security-sbom" 같은 요청에 쓴다.
---

# 보안 취약점 점검 · 조치 · SBOM

도구는 하나: `scripts/secsbom.py`(Python 3.9+ · Docker Desktop 의 `docker scout`). 프로젝트마다 코드를 복사하지 않고 작업 폴더
(예: `<프로젝트>/security/<날짜>/`)에 결과만 쌓는다. 판단 기준과 실수 모음은 `references/`, 낼 문서의 틀은 `templates/`,
실제 한 번 돌린 기록(서버 이미지 11장 491 → 367건)은 `examples/`.

```bash
S=~/.claude/skills/security-sbom            # Codex 는 ~/.codex/skills/security-sbom
X="python $S/scripts/secsbom.py"
W=security/$(date +%F)                       # 작업 폴더
$X check                                     # 먼저: 빠진 것만 보고한다(아무것도 바꾸지 않음 · Docker Hub 로그인 여부 포함)
$X setup                                     # bandit · semgrep · jsonschema 를 ~/.security-sbom/venv 에(고정 판)
$X sast <저장소> --out $W/sast-<저장소>        # 언어를 보고 규칙 묶음을 고른다 → bandit.json · semgrep.json · SAST-요약.md
$X measure <대상…> --out $W/before --label 조치전   # 치명/고/중/낮음(전 등급) → summary.json
$X classify <대상> --out $W/classify          # 꾸러미별 "올림: 판" / not fixed
#   … 고친다(아래 2) · 다시 굽는다 …
$X measure <고친 대상…> --out $W/after --label 조치후
$X compare $W/before/summary.json $W/after/summary.json    # 대상별 전 → 후 표(마크다운)
$X sbom <납품 대상…> --out <릴리스>/sbom --title <판 이름>   # CycloneDX 1.5 + SPDX · INDEX.md · SHA256SUMS
$X validate <릴리스>/sbom                     # 공식 스키마 '정상' 이 아니면 종료 코드 1
```

**대상**: `레지스트리/이름:태그`(기본) · `local://이름:태그`(이 PC 이미지 — Windows 는 tar 로 저장해 잰다) ·
`sbom://<파일>.spdx.json`(예전에 뽑은 SBOM 을 **오늘 DB 로** 다시 잼) · `<폴더>`(이미지가 없는 프로젝트 — 잠금 파일로 언어 꾸러미만).

**도구 역할** — CycloneDX · SPDX 는 SBOM 을 적는 **형식(표준)** 이고 도구가 아니다. 대상에 따라 재는 도구가 다르다.

| 일 | 이미지 대상 | 소스 폴더 대상 |
|---|---|---|
| 취약점 건수(`measure` · `classify`) | docker scout(`quickview` · `cves`) | Trivy(공식 이미지 · 판 고정) |
| SBOM 만들기(`sbom`) | docker scout(`sbom`) | syft(공식 이미지 · 판 고정) |
| SBOM 형식 | CycloneDX 1.5 · SPDX 둘 다 | 같음 |
| 형식 검사(`validate`) | CycloneDX 공식 JSON 스키마 + jsonschema | 같음 |
| 소스 점검(`sast`) | — | semgrep(+ Python 은 bandit) |

**Docker 로그인**: docker scout 는 **Docker 계정 로그인이 필요**하다 — `docker login` 또는 Docker Desktop 의 Sign in
(Desktop 에 로그인돼 있으면 따로 안 해도 됨). `check` 가 로그인 여부를 본다(비밀 값은 읽지 않음). 로그인 · 비밀번호 · 토큰
입력은 **사람이 직접** 한다. CI 는 환경 변수 `DOCKER_SCOUT_HUB_USER` · `DOCKER_SCOUT_HUB_PASSWORD`(개인 접근 토큰).
소스 폴더 대상(Trivy · syft)과 `sast` 는 로그인 없이 되지만, 도구 이미지를 Docker Hub 에서 받으므로 익명 받기 한도에 걸리면 로그인한다.

## 0. 먼저 정할 것 · 사람에게 물을 것

프로젝트를 처음 볼 때 아래를 짧은 표로 만들어 사람에게 보이고 확인받는다. 사람이 "진행" 만 말해도 표는 **첫 보고에 꼭 보인다**
(기본값을 채워서). 재는 범위는 기본값으로 바로 이어 가도 되지만 **소스 · 저장소를 고치는 일은 "조치까지" 를 받은 뒤에만** 한다.
기본값으로 간 것은 결과서 1절 "가정한 범위" 에 적는다.

| 정할 것 | 보는 곳 · 기본 |
|---|---|
| **무엇을 내나** | 저장소 목록 · 언어(sast 가 센다) · 배포 형태(컨테이너 이미지 / 소스 · 라이브러리 / 설치본) |
| **점검만 / 조치까지** | 소스 · Dockerfile · 잠금 파일을 고쳐도 되나. 교재 · 견본 · 남의 저장소면 기본 **점검만**(조치는 결과서에 권고로). 고친 뒤 회귀를 돌릴 수 있는지(JDK · 시험 코드)도 같이 본다 |
| **낼 형식** | md 만 / Word(.docx, 4절) — Word 면 머리글에 넣을 **회사명 · 로고를 이때 같이 받는다**. 못 받으면 빈칸으로 뽑는다(지어내지 않는다) |
| **"0건" 의 범위** | 소스만 / 오픈소스까지 / 이미지 OS 꾸러미까지 · 치명·고위험만 / 전 등급. 고객 문서에 없으면 묻는 문안을 만들어 넘긴다(보내지 않는다). 모르면 **소스 전 등급 0 + 의존성 · 이미지 전 등급 측정 · 줄이기 + 남은 것 발현 조건** |
| **기준표** | 공공 · 국내 대기업이면 행안부 47개(`references/mois-47.md`) · 그 밖에는 OWASP Top 10 · CWE Top 25 로 적어도 된다 |
| **대상 판** | 결과서 · SBOM 은 **실제로 납품하는 판**(태그 · 커밋 · 묶음). 이미지 라벨 `org.opencontainers.image.revision` 으로 고친 커밋에서 구운 것인지 본다 — 태그만 옮겨 쓰는 이미지는 소스 고침이 안 실린다 |
| **순서** | 소스 0건 → 의존성 · 이미지 조치 → 묶음 → 설치 시험 → **그 뒤 최종 SBOM**(먼저 뽑으면 다시 뽑아야 한다) |

push · Release · 레지스트리 올리기 · 이미지 덮어쓰기 · 메일은 **하기 전에 사람에게 말하고** 승인받는다.

## 1. 소스 자체 점검 (`sast`)

- 언어별 파일 수를 세어 semgrep 규칙 묶음을 고른다(python · javascript · typescript · java · kotlin · golang · csharp · php · ruby ·
  c · rust · scala · swift · dockerfile · kubernetes) + 언제나 `p/secrets` · `p/owasp-top-ten`. Python 이 있으면 bandit 도.
  다른 묶음이 필요하면 `--packs`. 빼는 곳(시험 코드 · 생성물 · node_modules)은 `--exclude` 로 주고 결과서에 적는다.
- 결과를 **하나씩** 연다: 진짜 → 고친다 / 오탐 · 의도된 것 → 사유를 단 예외 표시. 숫자를 맞추려고 규칙을 끄지 않는다.
  흔한 잡힘과 고치는 법, 예외 표시 자리(여러 줄 식 · 문자열 안 금지)는 `references/sast.md`.
- **도구 0 ≠ 결함 없음**: 규칙이 없는 결함(검사 뒤 조건 없는 갱신 · 트랜잭션 경계 · 자원 해제 · 상태 전이 · 실수 비교 ·
  행위자 기록 · DDL 제약)은 `references/manual-review.md` 의 점검 목록(M1 ~ M12)과 찾는 명령으로 사람이 읽어 본다 — Java · JS 처럼
  bandit 이 안 도는 언어에서는 특히. 결과서에는 **도구 결과와 수동 확인 사항을 따로** 적는다. 호출 계층(화면 · API)이 없는 소스면
  인증 · 인가 · 오류 메시지는 "점검 불가" 로 적고 확인할 것을 남긴다.
- 요약에 "못 읽은 파일" 경고가 나오면 0 이 거짓일 수 있다 — 파싱이 깨진 파일부터 고친다.
- 다 고친 뒤 **같은 명령으로 다시 돌려 0** 을 확인하고, 그 커밋 · 도구 판 · 일자 · 규칙 묶음을 결과서에 적는다. 회귀 시험도 돌린다.
- 한 제품이 여러 저장소면 저장소마다 돈다(이미지 라벨의 revision 커밋으로 받는다).

## 2. 취약점 조치 (`measure` · `classify` · `compare`)

1. **조치 전 측정**: 지금 설치 · 납품된 판을 오늘 DB 로 잰다. 이미지가 없으면 그 판의 SBOM 을 `sbom://` 로, 소스 납품이면 폴더를.
   폴더에 의존성 파일이 하나도 없으면 "잴 꾸러미 없음" 으로 나온다(합계에 안 넣는다 — **0건이 아니다**). 이때 실행 환경
   (런타임 · DB 드라이버 · 프레임워크)은 배포 판으로 따로 잰다. 의존성 파일이 있는데 0 이면 "못 읽음"(종료 코드 1).
2. **가르기**(`classify`): 꾸러미마다 종류(deb · apk · pypi · npm · maven · golang · cargo · nuget …) · 판 · 건수 · 고친 판.
   - `올림: X` → 언어 꾸러미면 **고친 가장 작은 판으로, 그 꾸러미만** 올린다(생태계별 방법 `references/image-fix.md`).
     OS 꾸러미면 Dockerfile 에 꾸러미 올림 한 줄 · 소스 없는 이미지는 그 위에 한 겹(`examples/patch-layer.Dockerfile`).
   - `not fixed` → 앱이 안 쓰면 **뺀다**(모의 실행 · healthcheck · 진입점 확인 뒤). 쓰면 남기고 **발현 조건 문서**로.
3. 고친 것을 이 PC 에서 굽고 `local://` 로 재며 **기동을 확인**한다(health · import · 포트). 그다음 커밋 · (승인) push · CI.
4. **조치 후 측정**은 CI 가 올린 그 태그로, **조치 전과 같은 날** 잰다 → `compare` 표를 문서에 붙인다.
   숫자가 늘어난 대상은 그 사이 DB 에 새 CVE 가 들어온 것인지 확인해 적는다.
5. 겪었던 실수(Windows 경로 · 숨은 번들 꾸러미 · LFS 얕은 클론 · 기본 가지 이름 · 서브모듈 핀 순서 등): `references/pitfalls.md`.

## 3. SBOM (`sbom` · `validate`)

- 대상마다 CycloneDX 1.5(`*.cdx.json`) + SPDX(`*.spdx.json`) 둘 다 · 색인 `INDEX.md`(구성품 수 · 뽑은 날 취약점) · `SHA256SUMS`.
- docker scout 의 CycloneDX 는 공식 스키마에서 비정상이 흔하다(SPDX 목록에 없는 라이선스 id, 의존 ref 중복) — `sbom` 이
  내용을 바꾸지 않고 형식만 맞춘다. 반드시 `validate` 로 전부 '정상' 을 확인한다. 근거: `references/sbom.md`.
- 납품 묶음(tar · zip · 설치본)의 지문과 SBOM 을 뽑은 대상이 같은지(이미지 ID · 커밋) 대조해 적는다.
- 소스 폴더에 의존성 파일이 없으면 구성품 0 SBOM 을 내고 `INDEX.md` 에 "잴 꾸러미 없음" 주석을 단다. 의존성 파일이 있는데
  구성품 0 이면 실패로 내고 0 짜리 파일은 지운다(거짓 0 SBOM 이 납품 폴더에 남지 않게).

## 4. 낼 문서 (`templates/`)

- `자체-점검-결과서.md` — 개요(제품 · 커밋 · 일자 · 도구 · 범위) · 기준표 · 전 → 후 · 조치 내역 · 회귀 · 오픈소스 · 확약.
- `발현-조건.md` — 고친 판이 없어 남긴 꾸러미마다: CVE · 취약한 기능 · 이 제품에서 닿는가(근거) · 막는 장치 · 고친 판 나오면 할 일.
  추측으로 "영향 없음" 이라고 쓰지 않는다.
- `확약서.md` — 판 이름 · 지문 · 점검일 · 범위. 회사명은 채우고 날짜 · 담당(날인)은 비워 사람이 채운다.
- 숫자는 **잰 날 기준**이라고 반드시 적는다("0 은 오늘 잰 범위에서 0").
- **말투**: 개조식 `~했음 · ~함 · ~임 · ~음`. `~했다 · ~한다` 로 끝내지 않는다. 확약 문장 하나만 `~합니다`.
  내기 전에 `python scripts/report/tone.py <파일…>` 로 남은 `~다` 를 찾고, 맞으면 `--apply`(바뀐 것은 눈으로 한 번 더 본다).
  코드 블록 · 인라인 코드 안과 조사 '마다'(코일마다 · 날마다)는 건너뛴다.

### Word(.docx) 로 내기 (`scripts/report/`)

제출 서류는 Word 로 낸다(0단계에서 "md 만" 으로 정했으면 건너뜀). 머리글에 **회사 로고 · 회사명**, 바닥글에 회사명 · 문서명 · 쪽(n / N)이 들어간다.

1. `cd scripts/report && npm install` (docx 하나).
2. `templates/보고서-예시.json` 을 작업 폴더로 복사해 채운다 — `company`(회사명) · `logo`(PNG/JPEG, 없으면 null) ·
   `docs[]`(file · title · subtitle · info 표 · blocks). 블록 종류는 `build.js` 머리 주석(h1~h3 · p · bullets · numbered ·
   table · note · pledge · sign). 문서가 길거나 표를 계산해 만들면 `lib.js` 를 직접 `require` 해 스크립트로 짠다
   (`R.configure({company, logo})` → `R.T(...)` · `R.build(...)`).
3. `node build.js <spec.json>` → docx. 회사명 · 로고는 0단계에서 받은 것을 쓴다 — 폴더 이름 등에서 짐작해 넣지 않는다.
   못 받았으면 묻느라 멈추지 말고 `company: ""` · `logo: null` 로 뽑는다(머리글 회사명 없음 · 서명란 밑줄) → 채울 곳을 알린다.
4. **눈으로 확인**: PDF 로 바꿔 쪽마다 본다 — Windows 는 Word COM(`Documents.Open` → `SaveAs(<pdf>, 17)`), 그 밖은
   `soffice --headless --convert-to pdf`. 표 줄이 쪽 사이에서 쪼개지지 않는지, ':' 로 끝난 문단이 표와 떨어지지 않는지,
   확약 문장과 서명란이 한 쪽에 있는지 본다(`lib.js` 가 cantSplit · keepNext 로 막지만 확인은 한다).
5. 같은 내용의 md 도 근거 폴더에 둔다(차이 보기 · 검색용). 숫자는 docx 와 md 가 같아야 한다.

## 5. 동적 점검 · 모의해킹 (`scripts/dast/`)

떠 있는 시스템을 밖에서 공격해 보는 점검 — 소스 · 의존성 점검이 못 잡는 **인가 · 업무 규칙 · 설정** 결함을 잡는다.
고객 모의해킹은 사람이 요청을 바꿔 보는 수동 점검이므로 자동 스캔과 **사람 손 인가 시험**을 같이 한다.
절차 · 자주 나오는 결함 패턴(P1~P8)과 조치: `references/dast.md` · 점검 항목표(34항목): `references/web-checklist.md`.

```bash
D=$S/scripts/dast
bash $D/zap.sh baseline http://web:8080 $W/zap <compose 네트워크>                 # 웹 — 헤더 · 정보성 경고
DAST_TOKEN_A=… bash $D/zap.sh api openapi.json http://api:8000 $W/zap <네트워크>   # API — 기본 안전 모드
MSYS_NO_PATHCONV=1 DAST_TOKEN_A=… DAST_TOKEN_B=… python $D/authz_probe.py --base <URL> --openapi openapi.json \
  --scope-header <범위 헤더> --scope <A 의 범위> --path-param <name=value> --protected <로그인 필요 GET> \
  --redirect "<콜백 경로?x={url}>" --allowed-origin <허용 출처> --out $W/probe.md   # GET 만 보냄 · 의심 건이면 종료 코드 1
```

- **운영 · 고객 서버에 보내지 않는다** — 이 PC · 예행 환경(같은 판 · 같은 배치)만. 지우기 · 덮어쓰기 · 권한 바꾸기 시험은
  **버려도 되는 시험 자원** 위에서만(결함이 있으면 실제로 지워진다).
- 꼭 사람이 보는 곳: "가져오기 · 등록" 경로의 소유권(P1) · 범위 헤더 없는 요청(P2) · 콜백 닮은꼴(P3) · API 문서 노출(P4).
- 예행 설정(개발용 로그인 · 인증 위임 끔)이 운영과 다를 수 있다 — 결함이 운영 배치에서도 성립하는지 따로 보고 위험도를 배치별로 적는다.
- 고치면: 고친 파일만 얹은 시험 이미지로 재시험 → 새 시험이 **옛 코드에서 실패**하는지 → 같은 코드가 있는 모든 가지에.
- 결과서 틀: `templates/동적-점검-결과서.md`(항목표 · 찾은 것마다 재현 · 원인 · 조치 · 재시험).

## 보고

- 사람에게: 대상별 전 → 후 표, 남은 것과 그 까닭(not fixed · 앱이 씀), 커밋 · 태그 · 지문, 아직 안 한 것(수동 항목 · 설치 시험 · 메일).
- 비밀 값(토큰 · 키)은 길이만 말한다. 결과 파일에 고객 내부 주소 · 계정이 들어가면 보내기 전에 사람이 보게 한다.
