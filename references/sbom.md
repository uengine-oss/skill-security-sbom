# SBOM — 두 형식 · 공식 스키마 '정상' · 대조

## 무엇을 내나

    <릴리스>/sbom/<이미지>.cdx.json    CycloneDX 1.5 (JSON)
    <릴리스>/sbom/<이미지>.spdx.json   SPDX (JSON)
    <릴리스>/sbom/INDEX.md             이미지별 구성품 수 · 뽑은 날의 치명/고/중/낮음
    <릴리스>/sbom/SHA256SUMS           위 파일 전부의 지문

받는 쪽이 어느 형식을 쓰는지 다툴 것 없이 **둘 다** 낸다(같은 이미지 · 같은 날이라 내용은 같다).
라이선스 집계(강한 카피레프트 여부 · 못 읽은 것 목록)가 필요하면 `*.cdx.json` 의 `components[].licenses` 를 센다.

## docker scout 의 CycloneDX 가 '비정상' 인 까닭과 정리

고객이 CycloneDX 웹 도구로 유효성 검사를 하면 공식 1.5 스키마로 본다. docker scout 결과는 그대로면 대개 비정상이다(11개 중 9개).

1. **라이선스 `id` 에 SPDX 목록에 없는 값** — 데비안 저작권 파일의 `Artistic-dist` · `SMAIL-GPL`, 식 `Apache-2.0 WITH LLVM-exception`.
   → 목록(`schemas/cdx-1.5/spdx.schema.json` 의 enum)에 없으면 `license.name` 으로 옮긴다. 글자는 그대로.
2. **`dependencies` 에 같은 `ref` 가 두 번**(OS 항목 등) · `dependsOn` 중복 → 합친다.

`secsbom.py sbom` 이 둘을 하고, `secsbom.py validate` 가 `bom-1.5` · `spdx` · `jsf-0.82` 세 스키마로 Draft-7 검사를 한다
(format 검사 포함 — `rfc3987` · `rfc3339-validator` 가 있어야 URI · 날짜도 본다). 하나라도 비정상이면 종료 코드 1.

## 대조

- SBOM 을 뽑은 이미지가 **납품 묶음 안의 이미지와 같은지** 이미지 ID(또는 digest)로 대조해 결과서에 적는다.
- 묶음 지문(sha256)과 조각 파일(분할 업로드)의 지문도 대조한다 — 올린 뒤에는 Release 자산의 digest 와 로컬 파일을 다시 맞춘다.
- `INDEX.md` 의 취약점 수는 **뽑은 날 잰 값**이다. 결과서에 "측정일 기준" 이라고 적는다.

## 순서

이미지 조치가 끝나고, 묶음을 만들고, 예행(설치 시험)을 통과한 **뒤에** 최종 SBOM 을 뽑는다. 앞에서 뽑은 것은 연습 · 도구 확인용이다.
