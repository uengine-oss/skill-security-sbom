# 소스 자체 점검 — 고치는 법 · 예외 표시 규칙

도구가 **잡은 것**을 가르는 법이다. 도구가 규칙이 없어 못 잡는 결함(경쟁조건 · 트랜잭션 · 자원 해제 · 상태 전이 · 실수 비교 등)은
`manual-review.md` 로 따로 본다 — 도구 0 이 결함 0 은 아니다.

## 진짜인지 가르기

| 잡힌 것 | 대개 | 고치는 법 |
|---|---|---|
| B110 · B112 `try/except: pass` · `continue` | 오류를 삼킴(행안부 37) | `except Exception: log.warning("…", exc_info=True)` — 적어도 기록. 넓은 except(bare · Exception)만 잡힌다 |
| B101 `assert` | 최적화 실행(-O)에서 사라짐(38) | `if not 조건: raise RuntimeError("…")` |
| B108 `/tmp/…` 고정 | 경쟁조건(34) | `os.path.join(tempfile.gettempdir(), "…")` 또는 `tempfile.mkdtemp()` |
| B603 · B607 subprocess | 실행 파일을 PATH 에서 찾음 | 처음 한 번 `shutil.which("git") or "/usr/bin/git"` 로 절대 경로 · `shell=True` 금지 · 사용자 값은 인자 하나로 |
| B608 f-string SQL | 진짜일 수 있다 | 값은 바인딩. 표 · 열 이름처럼 바인딩 못 하는 것은 코드 상수만 · 아니면 따옴표 이스케이프 |
| B324 md5 · sha1 | 보안 용도가 아니면 오탐 | `hashlib.md5(b, usedforsecurity=False)` |
| B501 `verify=False` | 인증서 검증 끔(28) | 끄지 말고 사내 CA 번들을 설정으로. 끄는 길은 설정에서 명시할 때만 · 경고 로그 |
| B104 `0.0.0.0` | 컨테이너 안 듣기면 의도 | 사유 표시(밖에는 프록시만 연다) |
| B105 · B106 하드코드 비밀 | 대개 이름만 비밀 같은 상수 | 진짜 비밀이면 환경 변수 · 비밀 저장소로. 아니면 사유 표시 |
| semgrep 웹소켓 · 경로 | 진짜일 때가 많다 | 미들웨어가 웹소켓을 통과시키는지(Starlette BaseHTTPMiddleware 는 WS 를 안 거친다) · 화면이 준 경로를 그대로 쓰는지 |
| k8s securityContext 없음 | 권한 상승 | `allowPrivilegeEscalation: false` · `runAsNonRoot` |

진짜 높음(인증 없는 기능 · 경로 조작)은 설치된 곳에 노출되는지부터 보고, 노출되면 사람에게 먼저 알린다.

## 예외 표시(nosec · nosemgrep)

- 형식: `<코드>  # nosec B603 # 사유` — ID 를 꼭 적는다. 사유는 왜 발현되지 않는지 한 줄.
- 자리: 여러 줄에 걸친 호출은 식이 끝나는 줄에 단다(판마다 다르니 다시 돌려 확인). ast 노드의 end_lineno 를 쓰면 안전하다.
- 여러 줄 문자열 안에 표시를 넣으면 문자열 내용이 바뀐다 — 닫는 따옴표 뒤에 단다.
- 일괄 치환으로 따옴표 · 역슬래시가 깨지면 그 파일은 파싱 실패로 bandit 이 건너뛴다 — 0 이 거짓이 된다. 고친 뒤 ast.parse 로 확인하고 bandit 의 errors 를 본다.
- 예외 표시 수는 결과서에 같이 적는다 — "0건" 과 "예외 N건(사유 기재)" 를 함께.

## 줄 끝 · 인코딩

- Windows 작업 사본은 CRLF 일 수 있다. 스크립트로 고칠 때는 LF 로 고치고 원래 줄 끝으로 돌려 쓴다.
- Windows 콘솔 cp949 에서 특수 글자를 print 하면 죽는다 — `PYTHONIOENCODING=utf-8`.

## 다른 저장소 · 이미지

- 한 제품이 여러 저장소로 구워지면 이미지마다 라벨의 revision 커밋을 받아 같은 점검을 한다.
- 태그만 옮겨 쓰는 납품판 이미지는 소스를 고쳐도 반영되지 않는다 — CI 에 그 커밋에서 굽는 잡을 만든다.
