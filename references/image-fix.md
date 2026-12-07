# 이미지 취약점 조치 — 순서 · 언어별 판 올림 · 빼도 되나

실제로 겪은 실수와 해법은 `pitfalls.md`.

## 순서

1. `measure` 조치 전(설치 · 납품된 판, 오늘 DB) → 이미지마다 `classify`.
2. 언어 꾸러미는 **고친 가장 작은 판**으로 올린다(아래 표). 메이저를 건너뛰는 일괄 올림은 하지 않는다.
   CVE 가 여럿 걸린 꾸러미는 고친 판 중 가장 큰 것까지 올려야 다 걷힌다 — classify 의 "올림" 값이 그것이다.
3. OS 꾸러미: 고친 판이 **그 이미지의 정식 저장소에** 있으면(classify 가 확인 — "⚠ 정식 저장소에는 아직 없음" 이면 not fixed 로 본다) Dockerfile 에 꾸러미 올림 한 줄. 소스가 없는 납품판 이미지는 그 위에 올림 한 겹만 얹는다
   (`examples/patch-layer.Dockerfile`). not fixed 는 빼거나(아래), 남기고 발현 조건 문서로.
4. 이 PC 에서 굽고 → `measure local://…` → 기동 확인(health · import · 포트 듣기) → 커밋 → (승인) push → CI →
   그 태그를 `measure` → `compare`.

## 언어별 — 그 꾸러미만 올리기

| 생태계 | 잠금 | 그 꾸러미만 올리는 법 |
|---|---|---|
| Python · uv | `uv.lock` | `uv lock -P pkg==1.2.3 -P other==4.5.6` — 판 없이 이름만 주면 최신으로 뛴다 |
| Python · pip-tools / uv pip | `requirements.lock`(해시) | `requirements.txt` 에 바닥(`pkg>=1.2.3  # CVE-…`) → `uv pip compile … --upgrade-package pkg` |
| Python · poetry | `poetry.lock` | `poetry add pkg@^1.2.3` 또는 `poetry update pkg` |
| Node · npm | `package-lock.json` | 직접 의존: 범위 올리고 `npm install --package-lock-only` / 간접: `"overrides": {"pkg": "1.2.3"}` |
| Node · pnpm · yarn | `pnpm-lock.yaml` · `yarn.lock` | `pnpm.overrides` · `resolutions` |
| Node · bun | `bun.lock` | 범위 올리고 `bun install --lockfile-only` |
| Java · Maven | `pom.xml` | `<dependencyManagement>` 에 판 박기 · 스프링 부트는 `<properties>` 의 판 변수(예 `tomcat.version`) |
| Java · Gradle | `build.gradle(.kts)` | `constraints { implementation("g:a:1.2.3") }` 또는 플랫폼 BOM 판 |
| Go | `go.mod` | `go get pkg@v1.2.3 && go mod tidy` · 표준 라이브러리 CVE 는 **Go 판**을 올린다(빌드 이미지) |
| Rust | `Cargo.lock` | `cargo update -p pkg --precise 1.2.3` |
| .NET | `*.csproj` | `PackageReference` 판 · 간접은 `Directory.Packages.props` 의 중앙 판 |

올린 뒤 diff 로 **따라 오른 꾸러미**를 보고 적는다(예: 하나를 올리니 SDK 가 같은 메이저 안에서 같이 오름). 회귀 시험을 돌린다.

## OS 꾸러미 — 빼도 되나

- 이미지 안에서 모의 실행(`apt-get -s purge <꾸러미>` · alpine `apk del -s`)으로 같이 지워지는 것이 그 하나뿐인지 본다.
- `docker image inspect` 로 Healthcheck · Cmd · Entrypoint 를 본다 — healthcheck 가 curl 을 쓰면 curl 과 그 라이브러리는 못 뺀다.
- 소스 · 스크립트 · 진입점에서 그 실행 파일을 부르는지 찾는다(빌드 전용 — mvnw · gradlew — 은 제외).
- 대개 뺄 수 있는 것: wget · 빌드 도구(gcc · make · *-dev) · 번들 파이썬의 pip · setuptools · ensurepip 휠 · 설치에만 쓰는
  바이너리(uv · uvx 등) · 패키지 매니저 캐시.
- 대개 못 빼는 것: libc(glibc · musl) · libgcc-s1 · libstdc++6(스캐너에 **gcc-NN** 으로 보인다 — 컴파일러가 아니라 실행
  라이브러리) · perl-base · dash · dpkg · gpgv(apt) · ca-certificates · 앱이 쓰는 도구(git 등).
- 그래도 줄여야 하면 다단계 빌드로 실행 단계를 slim · distroless 로 — 검증 범위가 커지므로 사람에게 먼저 묻는다.

## 기록할 것

이미지마다: 조치 전 · 후 치명/고/중/낮음, 한 조치, 남은 것과 까닭(not fixed · 앱이 씀), 커밋 · 태그 · 이미지 ID, 잰 날 · 도구 판.
