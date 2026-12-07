# 소스 없이 받은 납품판 이미지 위에 "꾸러미 올림" 한 겹만 얹는다(ubuntu · debian 기반).
# alpine 이면 apt 줄을 `apk upgrade --no-cache` · `apk del $PURGE` 로 바꾼다.
#
#   docker build --build-arg BASE=<원래 이미지> --build-arg PURGE="wget" -t <새 태그> .
#
# PURGE — 앱이 안 쓰는 꾸러미(고친 판이 없는 것)를 이 겹에서 뺀다. 빼기 전에 모의 실행으로
#   같이 지워지는 것이 그 하나뿐인지, healthcheck · 진입점이 쓰지 않는지 확인한다.
# 자동 정리(autoremove)는 하지 않는다 — 앱이 쓰는 자동 설치 꾸러미가 같이 빠질 수 있다.
# entrypoint · cmd · 사용자는 BASE 의 것을 그대로 물려받는다.
ARG BASE
FROM ${BASE}
ARG PURGE=""
RUN set -eux; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update -qq; \
    apt-get upgrade -y -qq --no-install-recommends >/dev/null; \
    if [ -n "$PURGE" ]; then apt-get purge -y -qq $PURGE >/dev/null; fi; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/*
