#!/usr/bin/env python3
"""authz_probe.py — 사용자 둘로 인가(남의 범위 · 범위 헤더 없음 · 미인증) · 토큰 위조 · 리다이렉트 닮은꼴 · API 문서 노출을 잰다.

**GET 요청만 보낸다**(지우기 · 덮어쓰기 시험은 references/dast.md 대로 버려도 되는 자원으로 사람이 한다).
표준 라이브러리만 쓴다. 토큰은 환경 변수로만 받고 화면에는 길이만 쓴다.

    export DAST_TOKEN_A=…   # 범위의 주인(또는 관리자)
    export DAST_TOKEN_B=…   # 그 범위에 권한이 없는 사용자
    python authz_probe.py --base http://127.0.0.1:8080 --openapi openapi.json \
        --scope-header X-Scope --scope scope_a --path-param id=scope_a \
        --protected /api/projects --redirect "/api/auth/sso/init?callbackUrl={url}" \
        --allowed-origin http://127.0.0.1:8080 --out probe.md

결과: 표준 출력과 --out(마크다운) — 경로별 코드 · 의심 건 · 요약 표.
Git Bash 에서는 `/api/…` 인자가 Windows 경로로 바뀐다 → `MSYS_NO_PATHCONV=1` 을 붙인다(바뀐 값이면 멈춘다).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

try:
    sys.stdout.reconfigure(encoding="utf-8"); sys.stderr.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

DOC_PATHS = ["/docs", "/redoc", "/openapi.json", "/swagger", "/swagger-ui.html", "/api/docs", "/api/openapi.json",
             "/v3/api-docs", "/actuator", "/.env", "/.git/config"]
LOOKALIKES = ["https://www.example.org/", "//evil.example.org/", "javascript:alert(1)",
              "{origin}.evil.example.org/", "{origin}@evil.example.org/", "{origin}\\@evil.example.org",
              "{scheme}://user@{hostport}/"]


def call(base, path, token=None, scope_header=None, scope=None, timeout=10.0):
    h = {"Accept": "application/json"}
    if token:
        h["Authorization"] = "Bearer " + token
    if scope_header and scope:
        h[scope_header] = scope
    req = urllib.request.Request(base.rstrip("/") + path, headers=h, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(200_000).decode("utf-8", "replace"), r.headers.get("content-type", "")
    except urllib.error.HTTPError as e:
        return e.code, e.read(2000).decode("utf-8", "replace"), e.headers.get("content-type", "")
    except Exception as e:  # noqa: BLE001 — 시간 초과 · 스트림 등
        return "ERR", type(e).__name__, ""


def load_openapi(src, base, token):
    if os.path.exists(src):
        return json.load(open(src, encoding="utf-8"))
    code, body, _ = call(base, src, token)
    if code != 200:
        sys.exit(f"OpenAPI 를 못 읽음({code}) — 이미지 안에서 꺼내 파일로 주라: {src}")
    return json.loads(body)


def get_paths(spec, path_params):
    """경로 매개변수를 모두 채울 수 있고 필수 쿼리가 없는 GET 만."""
    out = []
    for path, ops in spec.get("paths", {}).items():
        op = ops.get("get")
        if not op:
            continue
        if any(q.get("required") and q.get("in") == "query" for q in op.get("parameters", [])):
            continue
        names = re.findall(r"\{(\w+)\}", path)
        if any(n not in path_params for n in names):
            continue
        p = path
        for n in names:
            p = p.replace("{%s}" % n, urllib.parse.quote(path_params[n], safe=""))
        out.append((path, p))
    return out


def b64(o):
    return base64.urlsafe_b64encode(json.dumps(o, separators=(",", ":")).encode()).decode().rstrip("=")


def unb64(s):
    return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))


def forged_tokens(tok):
    parts = tok.split(".")
    if len(parts) != 3:
        return {}
    hd, pl, sg = parts
    try:
        claims = unb64(pl)
    except Exception:  # noqa: BLE001
        return {}
    bad = dict(claims)
    for k in ("role", "level", "scope"):
        if k in bad:
            bad[k] = "admin"
    bad["sub"] = "someone-else"
    body = b64(bad)
    empty = base64.urlsafe_b64encode(hmac.new(b"", (hd + "." + body).encode(), hashlib.sha256).digest()).decode().rstrip("=")
    return {
        "내용 변조(서명 그대로)": f"{hd}.{body}.{sg}",
        "alg=none": f"{b64({'alg': 'none', 'typ': 'JWT'})}.{body}.",
        "서명 빼기": f"{hd}.{pl}.",
        "HS256 빈 키": f"{hd}.{body}.{empty}",
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", required=True)
    ap.add_argument("--openapi", help="파일 경로 또는 base 아래 경로(예: /openapi.json)")
    ap.add_argument("--scope-header", help="범위 헤더 이름(예: X-Scope · X-Tenant-Id)")
    ap.add_argument("--scope", help="A 의 범위 값(B 에게는 권한이 없어야 함)")
    ap.add_argument("--path-param", action="append", default=[], help="경로 매개변수 채우기 name=value (여러 번)")
    ap.add_argument("--open", action="append", default=[], help="로그인 없이 열려도 되는 경로(여러 번)")
    ap.add_argument("--protected", help="토큰 위조 시험에 쓸 로그인 필요한 GET 경로")
    ap.add_argument("--redirect", help="리다이렉트 시험 경로 — 값 자리는 {url}")
    ap.add_argument("--allowed-origin", help="허용된 콜백 출처(정상 값 · 닮은꼴의 바탕)")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--out")
    a = ap.parse_args()
    for v in [*a.open, a.protected or "", a.redirect or ""]:
        if re.match(r"^[A-Za-z]:[\\/]", v):
            sys.exit(f"경로 인자가 Windows 경로로 바뀌었음({v}) — MSYS_NO_PATHCONV=1 을 붙여 다시 돌린다")

    ta, tb = os.environ.get("DAST_TOKEN_A", ""), os.environ.get("DAST_TOKEN_B", "")
    print(f"토큰 A {len(ta)}자 · B {len(tb)}자")
    lines = ["# 인가 · 토큰 · 리다이렉트 · 문서 경로 점검", "", f"- 대상 `{a.base}` · GET 만 보냄", ""]
    suspects = []

    if a.openapi and ta and tb:
        spec = load_openapi(a.openapi, a.base, ta)
        params = dict(p.split("=", 1) for p in a.path_param)
        rows = []
        for raw, p in get_paths(spec, params):
            ca, ba, _ = call(a.base, p, ta, a.scope_header, a.scope, a.timeout)
            cb, bb, _ = call(a.base, p, tb, a.scope_header, a.scope, a.timeout)
            cn, _, _ = call(a.base, p, tb, None, None, a.timeout)
            c0, _, _ = call(a.base, p, None, a.scope_header, a.scope, a.timeout)
            rows.append((raw, ca, cb, cn, c0))
            if cb == 200 and ca == 200 and ba == bb and len(ba) > 40 and raw not in a.open:
                suspects.append(f"남의 범위가 그대로 보임: `{raw}` (A·B 응답 같음)")
            if c0 == 200 and ca == 200 and raw not in a.open:
                suspects.append(f"로그인 없이 열림: `{raw}`")
            print(f"{raw:60} A={ca} B={cb} B·헤더없음={cn} 익명={c0}")
        from collections import Counter
        lines += ["## 1. GET 경로 인가", "", f"- 경로 {len(rows)}개(경로 매개변수를 채울 수 있고 필수 쿼리 없는 것)", "",
                  "| 경우 | 응답 코드 분포 |", "|---|---|",
                  f"| A(주인) · 범위 A | {dict(Counter(r[1] for r in rows))} |",
                  f"| B(남) · 범위 A | {dict(Counter(r[2] for r in rows))} |",
                  f"| B · 범위 헤더 없음 | {dict(Counter(r[3] for r in rows))} |",
                  f"| 익명 · 범위 A | {dict(Counter(r[4] for r in rows))} |", ""]

    if a.protected and ta:
        lines += ["## 2. 토큰 위조", "", "| 위조 | 응답 |", "|---|---|"]
        for name, tok in forged_tokens(ta).items():
            c, why, _ = call(a.base, a.protected, tok, timeout=a.timeout)
            c = f"ERR({why})" if c == "ERR" else c
            lines.append(f"| {name} | {c} |")
            print(f"토큰 위조 {name}: {c}")
            if c == 200:
                suspects.append(f"위조 토큰이 통과: {name}")
        lines.append("")

    if a.redirect and a.allowed_origin:
        u = urllib.parse.urlparse(a.allowed_origin)
        lines += ["## 3. 리다이렉트 · 콜백 닮은꼴", "", "| 값 | 응답 |", "|---|---|"]
        good = a.allowed_origin.rstrip("/") + "/"
        cases = [good] + [x.format(origin=a.allowed_origin.rstrip("/"), scheme=u.scheme, hostport=u.netloc) for x in LOOKALIKES]
        for v in cases:
            c, _, _ = call(a.base, a.redirect.replace("{url}", urllib.parse.quote(v, safe="")), timeout=a.timeout)
            lines.append(f"| `{v}` | {c} |")
            print(f"콜백 {v}: {c}")
            if v != good and c == 200:
                suspects.append(f"닮은꼴 콜백이 통과: `{v}`")
        lines.append("")

    lines += ["## 4. 문서 · 숨긴 파일 경로(로그인 없이)", "", "| 경로 | 응답 | 형식 |", "|---|---|---|"]
    for p in DOC_PATHS:
        c, body, ct = call(a.base, p, timeout=a.timeout)
        lines.append(f"| `{p}` | {c} | {ct.split(';')[0]} |")
        if c == 200 and "html" not in ct and p not in a.open:
            suspects.append(f"로그인 없이 열림: `{p}`({ct.split(';')[0]})")
        elif c == 200 and ("swagger" in body.lower() or "redoc" in body.lower()):
            suspects.append(f"API 문서 화면이 열림: `{p}`")
    lines += ["", "> 200 · text/html 은 SPA 가 모르는 경로를 index 로 돌려준 것일 수 있음 — 본문을 열어 봄.", "",
              "## 의심 건", ""] + ([f"- {s}" for s in suspects] or ["- 없음"])
    text = "\n".join(lines) + "\n"
    if a.out:
        open(a.out, "w", encoding="utf-8").write(text)
        print("썼음:", a.out)
    print(f"의심 {len(suspects)}건")
    return 1 if suspects else 0


if __name__ == "__main__":
    sys.exit(main())
