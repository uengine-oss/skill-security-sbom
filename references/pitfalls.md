# 실수 모음 — 실제로 겪은 것

## 측정

| 증상 | 까닭 · 해법 |
|---|---|
| Windows 에서 `local://` 측정이 파일 잠금으로 실패 | `docker save` 후 `archive://C:/…/x.tar`(드라이브 문자 · 슬래시). `/c/…` 나 역슬래시 경로는 "찾을 수 없음" — `secsbom.py` 가 알아서 한다 |
| 조치 전 판 이미지가 이제 없다 | 그때 뽑은 SBOM 을 `sbom://파일.spdx.json` 으로 오늘 DB 로 잰다 |
| 스캐너가 OS 꾸러미에 "고친 판" 을 보이는데 다시 구워도 안 걷힌다 | 그 판이 배포판 **개발 줄기**(alpine edge · debian sid)에만 있다 — 실제로 busybox 1.38.0-r9 · musl 1.2.6-r6 이 edge 에만 있고 3.24 는 1.37.0-r32 · 1.2.6-r3 이었다. `classify` 가 이미지 안 `apk list -u` · `apt list --upgradable` 로 확인해 "⚠ 정식 저장소에는 아직 없음" 을 붙인다. 개발 줄기 꾸러미를 섞어 깔지 않는다 — not fixed 로 보고 발현 조건 문서 |
| 숫자가 오히려 늘었다 | 그 사이 DB 에 새 CVE. 같은 날 전 · 후를 다시 잰다. 다른 날 숫자와 섞지 않는다 |
| 요약줄 대신 꾸러미 한 줄을 전체로 읽었다 | quickview 의 `Target` 줄만 읽는다(꾸러미 줄도 `0C 2H …` 모양) |
| 결과 문서가 "아직 남았다" 고 적혀 있는데 이미 고쳤다 | 남은 수를 글로 박지 말고 뽑는 순간에 세어 적는다(`sbom` 의 INDEX.md 가 그렇게 한다) |
| Windows 에서 semgrep · bandit 결과 JSON 을 못 읽는다(UnicodeDecodeError) | 로캘(cp949)로 쓴다 — `secsbom.py` 가 `PYTHONUTF8=1` 로 부르고 읽을 때 인코딩을 차례로 시도한다 |
| bandit 이 시험 파일(`test_*.py`)까지 수천 건 센다 | `-x` 는 경로 fnmatch — 폴더 이름만 주면 `api/features/x/test_y.py` 가 안 빠진다. `*/tests/*` · `*/test_*.py` 꼴로 준다(기본값에 들어 있음) |
| semgrep 0 인데 errors 에 Timeout 이 있다 | 큰 파일에서 규칙별 시간 제한(기본 5초)에 걸려 **그 파일은 덜 본 것**. 그 파일들만 `--timeout 0` 으로 다시 돌려 0 · 오류 0 을 확인하고 결과서에 적는다 |
| 결과 파일에 이 PC 경로 · 계정 이름이 들어 있다 | bandit · semgrep · sarif 의 경로를 상대 경로로 바꾼 뒤 넘긴다(JSON 이 깨지지 않게 바꾼 뒤 다시 파싱) |

## 이미지 안의 숨은 꾸러미

| 증상 | 까닭 · 해법 |
|---|---|
| uv 가 받은 파이썬에 setuptools 가 잡힌다 | `site-packages` 의 setuptools · pkg_resources · _distutils_hack · distutils-precedence.pth 를 지운다(앱은 venv 를 쓴다) |
| pip 를 지웠는데 urllib3 · msgpack 이 잡힌다 | 스캐너가 `pip/_vendor/` 와 `ensurepip/_bundled/*.whl` 안까지 센다 — 둘 다 지운다 |
| python3-venv 가 옛 휠을 남긴다 | `python3-pip-whl` · `python3-setuptools-whl` 을 purge · `/usr/share/python-wheels` 삭제 |
| 설치 도구 바이너리(Rust · Go 로 만든)에 CVE | 실행 중에 안 부르면 굽기 마지막에 지운다 |
| node_modules 에 개발 의존 · 다른 워크스페이스가 실림 | `--production` · 워크스페이스 필터로 실행에 쓰는 것만 깐다 |

## 저장소 · CI

| 증상 | 까닭 · 해법 |
|---|---|
| 얕은 클론에서 push 가 LFS 검사로 거절 | 그 커밋이 LFS 를 안 건드려도 얕은 클론은 전부 새로 본다. LFS 를 가진 전체 클론으로 커밋을 fetch 해 거기서 push. 검사를 끄지 않는다 |
| `HEAD:main` push 가 새 가지를 만들려 한다 | 기본 가지가 `master` 인 저장소가 있다 — `git ls-remote origin` 으로 먼저 본다 |
| 서브모듈 핀을 올렸는데 CI 가 못 찾는다 | 서브모듈 저장소를 **먼저** push. 핀은 `git update-index --cacheinfo 160000,<sha>,<경로>`(작업 트리를 안 건드림) |
| 소스를 고쳤는데 이미지에 안 실렸다 | 그 이미지가 납품판 태그를 옮겨 쓰는 것이었다 — CI 에 그 커밋에서 굽는 잡을 만든다 |
| CI 가 레지스트리에 못 올린다(권한) | 패키지마다 그 저장소의 Actions 쓰기 권한이 필요하다 — 사람에게 부탁한다 |
| 일괄 치환 뒤 diff 가 파일 전체 | 작업 사본이 CRLF 였다 — LF 로 고치고 원래 줄 끝으로 돌려 쓴다 |

## 묶음 · 배포

| 증상 | 까닭 · 해법 |
|---|---|
| Release 를 스크립트로 다시 올리니 지문이 바뀐다 | 묶음을 다시 만들면 tar 가 달라질 수 있다 — 대조해 둔 파일을 그대로 올리고, 올라간 자산의 digest 를 로컬 sha256 과 대조 |
| 자산 하나 2 GiB 상한 | 1.9 GB 조각으로 나누고 조각 목록 · 전체 지문을 같이 올린다 — 받는 쪽은 이어 붙여 대조 |
| 서버 정리에 `docker system prune -a` | 내려가 있는 다른 제품 이미지까지 지운다 — `<none>` 만 ID 로 지운다 |
