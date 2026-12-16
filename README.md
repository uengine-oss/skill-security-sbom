# 보안 취약점 점검 · 조치 · SBOM 스킬

납품 · 배포 전에 고객사 보안 담당이 요구하는 세 가지를 **어떤 프로젝트든** 한 벌로 하는 Claude Code · Codex 스킬입니다.

1. **소스코드 자체 점검** — 저장소의 언어를 보고 semgrep 규칙 묶음을 고르고(Python 은 bandit 도), 진짜/오탐을 가려 고치거나 사유를 단 예외로 남깁니다. 공공 · 대기업 기준이 필요하면 행정안전부 소프트웨어 보안약점 47개 항목 대응표를 씁니다.
2. **취약점 조치** — 컨테이너 이미지 또는 소스 폴더를 docker scout 전 등급으로 재고, 꾸러미별로 "고친 판 있음 / not fixed" 를 가른 뒤, 고친 가장 작은 판으로 올리고 안 쓰는 꾸러미를 뺍니다. **같은 날 같은 DB 로 대상별 전 → 후 표**를 만듭니다.
3. **SBOM** — 대상마다 CycloneDX 1.5 + SPDX, CycloneDX 공식 스키마 '정상' 이 되게 정리하고 검사, 색인 · 지문.

4. **동적 점검(모의해킹)** — ZAP 자동 스캔 + 사용자 둘로 인가 시험(`scripts/dast/`), 자주 나오는 결함 패턴(가져오기 경로 소유권 · 범위 헤더 없는 프록시 · 콜백 닮은꼴 · API 문서 노출 · 보안 헤더 …)과 조치(`references/dast.md`), 34항목 점검표(`references/web-checklist.md`).

그리고 결과서 · 조치 불가 건 발현 조건 · 확약서 · 동적 점검 결과서의 틀(`templates/`).

지원: Python · JavaScript/TypeScript · Java/Kotlin · Go · C# · PHP · Ruby · C/C++ · Rust 등 semgrep 이 아는 언어, 서버 이미지 · 라이브러리 · 데스크톱 앱(이미지가 없으면 소스 폴더의 잠금 파일로 의존성을 잽니다).

## 설치

```sh
# Claude Code
git clone https://github.com/uengine-oss/skill-security-sbom.git ~/.claude/skills/security-sbom
# Codex
git clone https://github.com/uengine-oss/skill-security-sbom.git ~/.codex/skills/security-sbom
```

비공개 저장소라 GitHub 인증(`gh auth login` 등)이 필요합니다. 이미 있으면 그 폴더에서 `git pull`.

```sh
python ~/.claude/skills/security-sbom/scripts/secsbom.py check   # 점검만 — 빠진 것을 보여 줌(Docker Hub 로그인 여부 포함)
python ~/.claude/skills/security-sbom/scripts/secsbom.py setup   # bandit · semgrep · jsonschema 를 전용 venv 에
```

**처음 한 번: Docker 로그인.** docker scout(이미지 취약점 측정 · SBOM)는 Docker 계정 로그인이 필요합니다 — `docker login`
또는 Docker Desktop 의 Sign in. CI 는 `DOCKER_SCOUT_HUB_USER` · `DOCKER_SCOUT_HUB_PASSWORD`(개인 접근 토큰). 소스 폴더만 잴 때
(Trivy · syft)와 소스 점검(semgrep)은 로그인 없이 됩니다.

| 무엇 | 판 | 어디 |
|---|---|---|
| Docker Desktop(`docker scout` 포함) · `docker login` | scout 1.24 에서 검증 | 시스템 |
| Python | 3.9 이상(3.12 에서 검증) | 시스템 |
| bandit · semgrep · jsonschema · referencing · rfc3987 · rfc3339-validator | 1.9.4 · 1.188.0 · 고정 판(`secsbom.py` 의 `PINS`) | `~/.security-sbom/venv`(`SECSBOM_HOME` 으로 옮김 · 이미 깐 venv 는 `SECSBOM_VENV`) |
| CycloneDX 1.5 스키마 | CycloneDX/specification 1.5 그대로 | `schemas/cdx-1.5/`(Apache-2.0) |

Windows · macOS · Linux 에서 됩니다. Windows 에서 이 PC 이미지(`local://`)는 tar 로 저장해 재므로 이미지 크기만큼 디스크 여유가 필요합니다.

## 쓰는 법

Claude Code 에서 "이 프로젝트 보안 취약점 점검하고 SBOM 뽑아줘" 처럼 부르면 `SKILL.md` 의 절차(먼저 정할 것 → 소스 → 조치 → SBOM → 문서)를 따릅니다. 직접 쓸 때:

```sh
X="python ~/.claude/skills/security-sbom/scripts/secsbom.py"
$X sast ./my-repo --out work/sast                       # 언어 자동 · bandit.json · semgrep.json · SAST-요약.md
$X sast ./my-repo --out work/sast --packs p/java p/secrets   # 규칙 묶음을 직접
$X measure ghcr.io/org/api:1.0 ghcr.io/org/web:1.0 --out work/before --label 조치전
$X classify ghcr.io/org/api:1.0 --out work/classify     # 꾸러미별 올림 판 / not fixed
$X measure ghcr.io/org/api:1.1 ghcr.io/org/web:1.1 --out work/after --label 조치후
$X compare work/before/summary.json work/after/summary.json
$X sbom ghcr.io/org/api:1.1 ghcr.io/org/web:1.1 --out release/sbom --title "제품 1.1"
$X sbom ./my-library --out release/sbom                 # 이미지가 없는 프로젝트
$X validate release/sbom
```

대상: `레지스트리/이름:태그`(기본) · `local://이름:태그`(이 PC) · `sbom://파일.spdx.json`(예전 SBOM 을 오늘 DB 로 다시 잼) · `<폴더>`(소스).

## 들어 있는 것

| 파일 | 무엇 |
|---|---|
| `SKILL.md` | 절차(먼저 정할 것 → 소스 → 조치 → SBOM → 문서) |
| `scripts/secsbom.py` | check · setup · sast · measure · classify · compare · sbom · validate |
| `references/mois-47.md` | 행안부 47개 항목 ↔ CWE ↔ bandit ↔ semgrep 규칙 수 |
| `references/sast.md` | 흔한 잡힘과 고치는 법 · 예외 표시 자리 |
| `references/manual-review.md` | 도구가 못 잡는 결함(경쟁조건 · 트랜잭션 · 자원 해제 · 상태 전이 · 실수 비교 · DDL 제약) 점검 목록과 찾는 명령 |
| `references/image-fix.md` | 조치 순서 · 생태계별(uv · pip · npm · bun · Maven · Gradle · Go · cargo · .NET) 그 꾸러미만 올리기 · 빼도 되나 |
| `references/pitfalls.md` | 실제로 겪은 실수와 해법 |
| `references/sbom.md` | 두 형식 · 공식 스키마 정리 · 대조 |
| `templates/` | 자체 점검 결과서 · 발현 조건 · 확약서 |
| `examples/` | 서버 이미지 11장 491 → 367 기록 · 소스 없는 이미지 위 올림 한 겹 Dockerfile |

숫자는 **잰 날 기준**입니다. 취약점 DB 는 날마다 바뀌므로 전 · 후는 같은 날 다시 재서 비교합니다.
