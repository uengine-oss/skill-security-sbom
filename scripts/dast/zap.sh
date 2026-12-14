#!/usr/bin/env bash
# zap.sh — OWASP ZAP 공식 이미지로 웹 baseline · OpenAPI api-scan 을 돌린다(예행 · 이 PC 대상만).
#
#   bash zap.sh baseline <대상 URL> <결과 폴더> [docker 네트워크]
#   DAST_TOKEN_A=… bash zap.sh api <openapi.json> <API 기본 URL> <결과 폴더> [docker 네트워크] [--active]
#
# - 대상이 compose 안의 서비스면 네트워크를 주고 URL 은 서비스 이름으로(예: http://web:8080) — 다시 띄우면 IP 가 바뀜.
# - api 는 기본이 안전 모드(-S: 수동 스캔만). 주입 시험까지 하려면 --active(쓰기 요청이 나가니 버려도 되는 예행에서만).
# - Git Bash 는 /zap/wrk 를 Windows 경로로 바꾸므로 MSYS_NO_PATHCONV=1 로 돈다.
# - 토큰은 환경 변수로만 받고 화면에 쓰지 않는다.
set -euo pipefail
IMG=${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable}
mode=${1:?baseline|api}; shift
abspath() { (cd "$1" && (pwd -W 2>/dev/null || pwd)); }
case "$mode" in
  baseline)
    url=${1:?대상 URL}; out=${2:?결과 폴더}; net=${3:-}
    mkdir -p "$out"; W=$(abspath "$out")
    MSYS_NO_PATHCONV=1 docker run --rm ${net:+--network "$net"} -v "$W:/zap/wrk:rw" "$IMG" \
      zap-baseline.py -t "$url" -J baseline.json -r baseline.html -I | grep -E "^(WARN|FAIL)-NEW|FAIL-NEW:" || true
    ;;
  api)
    spec=${1:?openapi.json}; api=${2:?API 기본 URL}; out=${3:?결과 폴더}; net=${4:-}; active=${5:-}
    mkdir -p "$out"; cp "$spec" "$out/openapi.json"; W=$(abspath "$out")
    safe="-S"; [ "$active" = "--active" ] && safe=""
    auth=()
    if [ -n "${DAST_TOKEN_A:-}" ]; then
      auth=(-z "replacer.full_list(0).description=auth;replacer.full_list(0).enabled=true;replacer.full_list(0).matchtype=REQ_HEADER;replacer.full_list(0).matchstr=Authorization;replacer.full_list(0).regex=false;replacer.full_list(0).replacement=Bearer ${DAST_TOKEN_A}")
    fi
    MSYS_NO_PATHCONV=1 docker run --rm ${net:+--network "$net"} -v "$W:/zap/wrk:rw" "$IMG" \
      zap-api-scan.py -t /zap/wrk/openapi.json -f openapi -O "$api" -J api.json -r api.html $safe -I "${auth[@]}" \
      | grep -E "^(WARN|FAIL)-NEW|FAIL-NEW:" || true
    ;;
  *) echo "모름: $mode (baseline | api)" >&2; exit 2 ;;
esac
echo "결과: $out"
