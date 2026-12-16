# -*- coding: utf-8 -*-
"""소스 자체 점검 · 컨테이너 이미지 취약점 조치 · SBOM 추출을 한 도구로.

    python secsbom.py check                         # 도구가 다 있는지(아무것도 바꾸지 않음)
    python secsbom.py setup                         # bandit · semgrep · jsonschema 를 전용 venv 에
    python secsbom.py sast <저장소> --out <폴더>      # 언어를 보고 bandit(Python) + semgrep 규칙 묶음 → JSON + 요약표
    python secsbom.py measure <이미지…> --out <폴더>   # 이미지별 치명/고/중/낮음(전 등급) → summary.json
    python secsbom.py classify <이미지> --out <폴더>   # 취약 꾸러미별 종류 · 판 · 건수 · 고친 판(없으면 not fixed)
    python secsbom.py compare <전 summary.json> <후 summary.json>   # 이미지별 전 → 후 표(마크다운)
    python secsbom.py sbom <이미지…> --out <폴더>      # CycloneDX 1.5 + SPDX · 스키마에 맞게 정리 · INDEX · SHA256SUMS
    python secsbom.py validate <폴더>                # *.cdx.json 이 CycloneDX 1.5 공식 스키마로 '정상' 인지

대상(measure · classify · sbom 에 주는 것 — docker scout 규칙):
    registry://ghcr.io/org/img:tag   레지스트리의 것(기본 — 이름만 주면 이것으로 본다)
    local://img:tag                  이 PC 의 것. Windows 에서는 docker save 한 tar 를 archive:// 로 잰다(파일 잠금 회피)
    sbom://파일.spdx.json            예전에 뽑은 SBOM 을 **오늘 DB** 로 다시 잰다(조치 전 판 재측정에 씀)
    <폴더 경로> · fs://<폴더>         이미지가 없는 프로젝트 — 소스 폴더의 잠금 파일(uv.lock · package-lock.json ·
                                    pom.xml · go.sum …)로 언어 꾸러미만 잰다. 취약점은 Trivy, SBOM 은 syft
                                    (둘 다 공식 도커 이미지 · 판 고정 · 처음 한 번 받는다)
                                    의존성 파일이 하나도 없으면 "잴 꾸러미 없음" 으로 적는다(0건으로 세지 않음) ·
                                    있는데 도구가 0 을 내면 "못 읽음"(거짓 0 을 막는다)

⚠ 숫자는 **같은 날 · 같은 도구 · 같은 DB** 로 잰 것끼리만 비교한다. 취약점 DB 는 날마다 바뀐다.
"""
import argparse
import glob
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import OrderedDict, defaultdict
from datetime import date
try:
    from urllib.parse import unquote
except ImportError:  # python2
    from urllib import unquote

for _s in (sys.stdout, sys.stderr):
    if hasattr(_s, "reconfigure"):
        _s.reconfigure(encoding="utf-8", errors="replace")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCHEMA_DIR = os.path.join(ROOT, "schemas", "cdx-1.5")
HOME = os.environ.get("SECSBOM_HOME") or os.path.join(os.path.expanduser("~"), ".security-sbom")
VENV = os.environ.get("SECSBOM_VENV") or os.path.join(HOME, "venv")   # 이미 bandit · semgrep 를 깐 venv 가 있으면 그것으로
VENV_BIN = os.path.join(VENV, "Scripts" if os.name == "nt" else "bin")

# 판을 박는다 — 결과서에 "도구 · 판" 을 적어야 하고, 다시 돌렸을 때 같은 규칙이어야 한다.
PINS = ["bandit==1.9.4", "semgrep==1.188.0", "jsonschema==4.25.1", "referencing==0.36.2",
        "rfc3987==1.3.8", "rfc3339-validator==0.1.4"]
# 언어마다 semgrep 규칙 묶음 — 저장소의 파일 확장자로 고른다(--packs 로 직접 줄 수도 있다).
# 언제나 붙이는 것: p/secrets(하드코드 비밀) · p/owasp-top-ten.
LANG_PACKS = OrderedDict([
    ("python", ((".py",), "p/python")),
    ("javascript", ((".js", ".jsx", ".mjs", ".cjs", ".vue"), "p/javascript")),
    ("typescript", ((".ts", ".tsx"), "p/typescript")),
    ("java", ((".java",), "p/java")),
    ("kotlin", ((".kt", ".kts"), "p/kotlin")),
    ("go", ((".go",), "p/golang")),
    ("csharp", ((".cs",), "p/csharp")),
    ("php", ((".php",), "p/php")),
    ("ruby", ((".rb",), "p/ruby")),
    ("c", ((".c", ".h", ".cpp", ".cc", ".hpp"), "p/c")),
    ("rust", ((".rs",), "p/rust")),
    ("scala", ((".scala",), "p/scala")),
    ("swift", ((".swift",), "p/swift")),
    ("dockerfile", (("Dockerfile",), "p/dockerfile")),
    ("kubernetes", ((".yaml", ".yml"), None)),   # 매니페스트가 있으면 아래에서 p/kubernetes
])
ALWAYS_PACKS = ["p/secrets", "p/owasp-top-ten"]
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "target", "__pycache__", ".next", "vendor"}
SEV = ["C", "H", "M", "L"]


def detect_langs(repo, exclude):
    """저장소의 언어별 파일 수. 빼는 폴더는 세지 않는다."""
    skip = SKIP_DIRS | set(exclude)
    count = defaultdict(int)
    k8s = False
    for root, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
        for f in files:
            for lang, (exts, _p) in LANG_PACKS.items():
                if lang == "kubernetes":
                    continue
                if f.endswith(exts) or (lang == "dockerfile" and f.startswith("Dockerfile")):
                    count[lang] += 1
            if not k8s and f.endswith((".yaml", ".yml")):
                try:
                    head = io.open(os.path.join(root, f), encoding="utf-8", errors="ignore").read(4000)
                    k8s = "apiVersion:" in head and "kind:" in head
                except OSError:
                    pass
    if k8s:
        count["kubernetes"] = 1
    return count


def packs_for(langs):
    packs = []
    for lang in langs:
        p = "p/kubernetes" if lang == "kubernetes" else LANG_PACKS[lang][1]
        if p and p not in packs:
            packs.append(p)
    return packs + ALWAYS_PACKS


def run(cmd, timeout=3600, check=False, env=None):
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
                       env=env)
    if check and p.returncode:
        sys.exit("실패: %s\n%s" % (" ".join(cmd), (p.stderr or p.stdout)[-2000:]))
    return p


def utf8_env():
    """semgrep · bandit 은 Windows 에서 결과 JSON 을 로캘(cp949)로 쓴다 — 한글 코드 조각이 있으면 utf-8 로 못 읽는다."""
    e = dict(os.environ)
    e["PYTHONUTF8"] = "1"
    e["PYTHONIOENCODING"] = "utf-8"
    return e


def load_json(path):
    raw = open(path, "rb").read()
    for enc in ("utf-8", "cp949", "latin-1"):
        try:
            return json.loads(raw.decode(enc))
        except (UnicodeDecodeError, ValueError):
            continue
    sys.exit("JSON 을 못 읽음: %s" % path)


def tool(name):
    """venv 의 것을 먼저, 없으면 PATH 의 것."""
    for ext in ("", ".exe"):
        c = os.path.join(VENV_BIN, name + ext)
        if os.path.exists(c):
            return c
    return shutil.which(name)


# ── check · setup ─────────────────────────────────────────────────────────────
HUB = ("https://index.docker.io/v1/", "index.docker.io", "docker.io", "registry-1.docker.io")


def docker_hub_login():
    """Docker Hub 에 로그인돼 있나 → (True · False · None(모름), 설명). 비밀 값은 읽지 않는다 —
    config.json 의 키와 자격 증명 도우미의 서버 목록(`list` 는 서버 → 사용자 이름만 준다)만 본다.
    docker scout 는 Docker 계정 로그인이 필요하다(docker login 또는 Docker Desktop 의 Sign in · CI 는 환경 변수)."""
    if os.environ.get("DOCKER_SCOUT_HUB_USER") and os.environ.get("DOCKER_SCOUT_HUB_PASSWORD"):
        return True, "환경 변수 DOCKER_SCOUT_HUB_USER · DOCKER_SCOUT_HUB_PASSWORD"
    path = os.path.join(os.environ.get("DOCKER_CONFIG") or os.path.join(os.path.expanduser("~"), ".docker"), "config.json")
    try:
        cfg = json.load(io.open(path, encoding="utf-8"))
    except (IOError, OSError, ValueError):
        return False, "docker 설정 파일 없음(%s)" % path
    auths = cfg.get("auths") or {}
    if any(isinstance(auths.get(h), dict) and (auths[h].get("auth") or auths[h].get("identitytoken")) for h in HUB):
        return True, "config.json"
    helpers = [v for k, v in (cfg.get("credHelpers") or {}).items() if k in HUB]
    store = helpers[0] if helpers else cfg.get("credsStore")
    if not store:
        return False, "자격 증명 없음"
    exe = shutil.which("docker-credential-" + store)
    if not exe:
        return None, "자격 증명 도우미 docker-credential-%s 를 못 찾음" % store
    try:
        servers = json.loads(run([exe, "list"], timeout=30).stdout or "{}")
    except (ValueError, OSError, subprocess.TimeoutExpired):
        return None, "자격 증명 목록을 못 읽음(docker-credential-%s list)" % store
    if any(h in servers for h in HUB):
        return True, "자격 증명 저장소 %s" % store
    return False, "자격 증명 저장소 %s 에 Docker Hub 없음" % store


def cmd_check(_a):
    ok = True
    rows = []
    d = run(["docker", "info", "--format", "{{.ServerVersion}}"]) if shutil.which("docker") else None
    rows.append(("docker 엔진", d is not None and d.returncode == 0, (d.stdout.strip() if d else "없음")))
    s = run(["docker", "scout", "version"]) if shutil.which("docker") else None
    sv = re.search(r"v?(\d+\.\d+\.\d+)", (s.stdout + s.stderr) if s else "")
    rows.append(("docker scout", bool(sv), sv.group(1) if sv else "없음 — Docker Desktop 에 들어 있다 · docker login 필요"))
    if shutil.which("docker"):
        li, why = docker_hub_login()
        rows.append(("docker 로그인(Docker Hub)", bool(li), why if li else (
            "%s — %s" % ("확인 못 함" if li is None else "없음", why) +
            " · 사람이 직접 `docker login` 또는 Docker Desktop 의 Sign in(CI: DOCKER_SCOUT_HUB_USER · DOCKER_SCOUT_HUB_PASSWORD)."
            " 이미지 대상 measure · classify · sbom 에 필요 · 소스 폴더 · sast 는 필요 없음")))
    for n in ("bandit", "semgrep"):
        t = tool(n)
        v = run([t, "--version"]).stdout.strip().splitlines()[:1] if t else []
        rows.append((n, bool(t), (v[0] if v else "없음 — setup")))
    try:
        r = run([os.path.join(VENV_BIN, "python"), "-c", "import jsonschema,referencing;print(jsonschema.__version__)"])
        js = r.returncode == 0
    except (FileNotFoundError, OSError):
        js = False
    rows.append(("jsonschema(validate)", js, "venv " + VENV if js else "없음 — setup"))
    rows.append(("CycloneDX 1.5 스키마", os.path.exists(os.path.join(SCHEMA_DIR, "bom-1.5.schema.json")), SCHEMA_DIR))
    for name, good, note in rows:
        print("[%s] %-22s %s" % ("있음" if good else "없음", name, note))
        ok &= bool(good)
    return 0 if ok else 1


def cmd_setup(_a):
    py = shutil.which("python3") if os.name != "nt" else shutil.which("python")
    py = py or sys.executable
    if not os.path.exists(VENV):
        print("venv 만들기:", VENV)
        run([py, "-m", "venv", VENV], check=True)
    pip = [os.path.join(VENV_BIN, "python"), "-m", "pip", "install", "-q", "--disable-pip-version-check"]
    print("설치:", " ".join(PINS))
    run(pip + PINS, timeout=3600, check=True)
    return cmd_check(None)


# ── sast ─────────────────────────────────────────────────────────────────────
def cmd_sast(a):
    repo = os.path.abspath(a.repo)
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    # bandit -x 는 경로 fnmatch — 폴더 이름은 어느 깊이든, 파일 패턴(test_*.py)도 어느 깊이든 걸리게
    excl = ",".join(("*/%s" % x) if any(c in x for c in "*?") or x.endswith(".py") else ("*/%s/*" % x)
                    for x in a.exclude)
    langs = detect_langs(repo, a.exclude)
    packs = a.packs or packs_for(langs)
    print("언어: %s" % (" · ".join("%s %d" % kv for kv in sorted(langs.items(), key=lambda x: -x[1])) or "못 찾음"))
    s = tool("semgrep")
    if not s:
        sys.exit("semgrep 이 없다 — python secsbom.py setup")
    b = tool("bandit") if langs.get("python") else None
    if langs.get("python") and not b:
        sys.exit("Python 이 있는데 bandit 이 없다 — python secsbom.py setup")
    bd = {"results": [], "metrics": {}}
    if b:
        bj = os.path.join(out, "bandit.json")
        print("bandit …")
        run([b, "-r", repo, "-x", excl, "-f", "json", "-o", bj, "-q"], timeout=7200, env=utf8_env())
        bd = load_json(bj)
    sj = os.path.join(out, "semgrep.json")
    print("semgrep …(규칙 묶음 %s)" % " ".join(packs))
    cfg = []
    for p in packs:
        cfg += ["--config", p]
    env_cmd = [s, "scan", "--json", "--metrics", "off", "--quiet", "-o", sj] + cfg
    for x in a.exclude:
        env_cmd += ["--exclude", x]
    run(env_cmd + [repo], timeout=7200, env=utf8_env())
    sd = load_json(sj)
    bres = bd.get("results", [])
    sres = sd.get("results", [])
    bsev = defaultdict(int)
    bids = defaultdict(int)
    for r in bres:
        bsev[r["issue_severity"]] += 1
        bids[r["test_id"]] += 1
    ssev = defaultdict(int)
    srule = defaultdict(int)
    for r in sres:
        ssev[r["extra"].get("severity", "?")] += 1
        srule[r["check_id"].split(".")[-1]] += 1
    lines = ["# 소스 자체 점검 — %s" % os.path.basename(repo), "",
             "- 일자 %s · 커밋 `%s`" % (date.today().isoformat(), git_head(repo)),
             "- 도구: %ssemgrep %s(%s)" % (("bandit %s · " % ver(b)) if b else "", ver(s), " ".join(packs)),
             "- 언어(파일 수): %s" % (" · ".join("%s %d" % kv for kv in sorted(langs.items(), key=lambda x: -x[1])) or "—"),
             "- 뺀 곳: %s" % (", ".join(a.exclude) or "없음"),
             "", "| 도구 | 합계 | 높음 | 중간 | 낮음 |", "|---|---:|---:|---:|---:|",
             ("| bandit | %d | %d | %d | %d |" % (len(bres), bsev["HIGH"], bsev["MEDIUM"], bsev["LOW"])) if b
             else "| bandit | — | — | — | — |",
             "| semgrep | %d | %d | %d | %d |" % (len(sres), ssev["ERROR"], ssev["WARNING"], ssev["INFO"]), ""]
    errs = sd.get("errors") or []
    if errs:
        lines += ["⚠ semgrep 이 못 읽은 파일 %d개 — 0 이 거짓일 수 있다(semgrep.json 의 errors)" % len(errs)]
    if bd.get("errors"):
        lines += ["⚠ bandit 이 못 읽은 파일 %d개 — 파싱 실패한 파일은 건너뛴다(bandit.json 의 errors)" % len(bd["errors"])]
    if bids:
        lines += ["bandit 규칙별: " + " · ".join("%s %d" % kv for kv in sorted(bids.items(), key=lambda x: -x[1]))]
    if srule:
        lines += ["semgrep 규칙별: " + " · ".join("%s %d" % kv for kv in sorted(srule.items(), key=lambda x: -x[1]))]
    nosec = bd.get("metrics", {}).get("_totals", {}).get("nosec", 0)
    lines += ["", "nosec 표시(사유를 단 예외): %s" % nosec,
              "다음: 하나씩 열어 진짜/오탐을 가르고, 진짜는 고치고 오탐은 `# nosec <ID> # 사유` 로 남긴다(references/sast.md).",
              "그리고: 0 이어도 규칙이 없는 결함(검사 뒤 갱신 · 트랜잭션 · 자원 해제 · 상태 전이 · 실수 비교)은 "
              "references/manual-review.md 로 사람이 본다 — 결과서에 도구 결과와 따로 적는다."]
    md = os.path.join(out, "SAST-요약.md")
    io.open(md, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("\n".join(l for l in lines[2:12] if l))
    print("→", md)
    return 0 if not bres and not sres else 1


def git_head(repo):
    r = run(["git", "-C", repo, "rev-parse", "--short", "HEAD"])
    return r.stdout.strip() or "?"


def ver(t):
    r = run([t, "--version"])
    m = re.search(r"(\d+\.\d+\.\d+)", r.stdout + r.stderr)
    return m.group(1) if m else "?"


# ── 이미지 이름 → scout 대상 ───────────────────────────────────────────────────
class Target(object):
    """scout 에 줄 대상. local:// 은 Windows 에서 tar 로 저장해 archive:// 로 넘긴다."""

    def __init__(self, ref, direct=False):
        self.ref = ref
        self.tmp = None
        # direct=True: Windows 에서도 tar 로 저장하지 않고 local:// 그대로 넘긴다.
        # docker scout 1.24 의 `sbom --format cyclonedx|spdx` 는 archive://C:/… 를 이미지 이름으로
        # 읽으려다 "could not parse reference" 로 빈 파일을 낸다(2026-12-16) — sbom 만 직접 넘긴다.
        self.direct = direct

    def __enter__(self):
        r = self.ref
        if r.startswith(("registry://", "sbom://", "archive://", "oci-dir://", "fs://")):
            return r
        if r.startswith("local://") or r.startswith("image://"):
            img = r.split("://", 1)[1]
            if os.name == "nt" and not self.direct:
                self.tmp = tempfile.mkdtemp(prefix="secsbom-")
                tar = os.path.join(self.tmp, "img.tar")
                run(["docker", "save", "-o", tar, img], check=True)
                # ⚠ archive:// 에는 드라이브 문자 경로(C:/…)를 준다 — /c/… 나 역슬래시는 못 찾는다
                return "archive://" + tar.replace("\\", "/")
            return "local://" + img
        return "registry://" + r

    def __exit__(self, *exc):
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)


def short(ref):
    if os.path.isdir(ref):
        return os.path.basename(os.path.abspath(ref).rstrip("\\/"))
    n = ref.split("://", 1)[-1]
    if ref.startswith("fs://"):
        return os.path.basename(n.rstrip("\\/"))
    if n.endswith(".json"):
        return re.sub(r"\.(cdx|spdx)\.json$", "", os.path.basename(n))
    return n.split("/")[-1].split("@")[0].split(":")[0]   # 태그 · 다이제스트는 뗀다 — 전/후를 이름으로 맞춘다


# ── 소스 폴더(이미지가 없는 프로젝트) ─────────────────────────────────────────
# docker scout 의 fs:// 는 잠금 파일을 읽지 못한다(꾸러미 0개로 나와 "0건" 처럼 보인다 — 실제로 겪음).
# 그래서 폴더는 Trivy(취약점) · syft(SBOM, CycloneDX 1.5 를 고를 수 있다)를 공식 도커 이미지로 돌린다. 판은 박는다.
TRIVY_IMG = os.environ.get("SECSBOM_TRIVY", "aquasec/trivy:0.69.3")
SYFT_IMG = os.environ.get("SECSBOM_SYFT", "anchore/syft:v1.33.0")
DIR_SKIP = ["node_modules", ".venv", "venv", ".git", "dist", "build", "target", "vendor"]


def is_dir(ref):
    return ref.startswith("fs://") or os.path.isdir(ref)


def dir_path(ref):
    return os.path.abspath(ref[5:] if ref.startswith("fs://") else ref)


# 의존성 파일 — 하나도 없으면 외부 꾸러미를 안 쓰는 소스("잴 꾸러미 없음"), 있는데 도구가 0 을 내면 "못 읽음".
# 둘을 가르지 않으면 JDK 표준만 쓰는 레거시 견본이 "못 읽음" 으로, 합계는 0C 0H 0M 0L 로 나왔다(2026-12-16 겪음).
DEP_NAMES = {
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb",
    "requirements.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile", "Pipfile.lock", "setup.py", "setup.cfg",
    "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "go.mod", "go.sum", "Cargo.toml", "Cargo.lock",
    "packages.config", "packages.lock.json", "Directory.Packages.props", "composer.json", "composer.lock",
    "Gemfile", "Gemfile.lock", "conanfile.txt", "vcpkg.json", "Package.swift", "Package.resolved", "pubspec.lock", "mix.lock"}
DEP_EXT = (".csproj", ".fsproj", ".vbproj", ".gemspec", ".jar", ".war", ".ear")
DEP_RE = re.compile(r"^requirements.*\.txt$")
NO_PKGS = "no-packages"     # quickview 가 돌려주는 표시 — 숫자 0 과 다르다
NO_PKGS_NOTE = ("의존성 파일이 하나도 없음 → 외부 구성품 0(잴 것 없음 · '0건' 이 아님). "
                "실행 환경(런타임 · DB 드라이버 · 프레임워크)은 이 목록에 없음 — 배포 판으로 따로 뽑아 잼")


def dep_files(ref, limit=20):
    """폴더 안의 의존성 파일(매니페스트 · 잠금 파일 · 묶인 jar 등) 상대 경로. 도구와 같은 폴더(DIR_SKIP)는 뺀다."""
    root = dir_path(ref)
    found = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in DIR_SKIP]
        for f in files:
            if f in DEP_NAMES or f.endswith(DEP_EXT) or DEP_RE.match(f):
                found.append(os.path.relpath(os.path.join(d, f), root))
                if len(found) >= limit:
                    return found
    return found


def docker_on_dir(img, src, args, out=None, cache=None, timeout=3600):
    """폴더를 /src 로(읽기 전용) 붙여 도구 이미지를 돌린다. Git Bash 의 경로 바꾸기를 끈다(/src 가 C:/Program Files/Git/src 가 된다)."""
    cmd = ["docker", "run", "--rm", "-v", "%s:/src:ro" % src.replace("\\", "/")]
    if out:
        cmd += ["-v", "%s:/out" % out.replace("\\", "/")]
    if cache:
        cmd += ["-v", "%s:/root/.cache" % cache]
    env = dict(os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*")
    return run(cmd + [img] + args, timeout=timeout, env=env)


def trivy_dir(ref):
    """폴더의 잠금 파일을 Trivy 로 잰다 → (결과 dict 또는 None, 원문)."""
    args = ["fs", "--scanners", "vuln", "--format", "json", "--quiet"]
    for d in DIR_SKIP:
        args += ["--skip-dirs", "**/%s" % d]
    p = docker_on_dir(TRIVY_IMG, dir_path(ref), args + ["/src"], cache="secsbom-trivy-cache")
    try:
        return json.loads(p.stdout), p.stderr
    except ValueError:
        return None, (p.stderr or p.stdout)


def dir_counts(doc):
    c = [0, 0, 0, 0]
    targets = [r for r in (doc.get("Results") or []) if r.get("Class") == "lang-pkgs" or r.get("Type")]
    for r in targets:
        for v in r.get("Vulnerabilities") or []:
            s = v.get("Severity", "LOW")
            c[{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get(s, 3)] += 1
    return c, [r.get("Target") for r in targets]


def quickview(ref):
    if is_dir(ref):
        doc, err = trivy_dir(ref)
        if doc is None:
            return None, err
        counts, targets = dir_counts(doc)
        txt = "Trivy %s · 잠금 파일 %d개\n%s\n" % (TRIVY_IMG, len(targets), "\n".join(targets))
        if not targets:
            # 0 건이 아니다 — 숫자로 내면 거짓 0 이 된다. 의존성 파일이 아예 없는지 · 있는데 못 읽었는지 가른다.
            deps = dep_files(ref)
            if not deps:
                return NO_PKGS, txt + NO_PKGS_NOTE + "\n"
            return None, txt + ("의존성 파일 %d개가 있는데 Trivy 가 하나도 못 읽었다 — 0 이 아니라 못 잰 것"
                                "(잠금 파일 없이 매니페스트만 있으면 잠금 파일을 만든 뒤 다시 잰다):\n  %s\n"
                                % (len(deps), "\n  ".join(deps)))
        return counts, txt
    with Target(ref) as t:
        p = run(["docker", "scout", "quickview", t], timeout=3600)
    txt = (p.stdout or "") + (p.stderr or "")
    for line in txt.splitlines():
        if "Target" in line:
            m = re.search(r"(\d+)C\s+(\d+)H\s+(\d+)M\s+(\d+)L", line)
            if m:
                return [int(x) for x in m.groups()], txt
    return None, txt


# ── measure · compare ─────────────────────────────────────────────────────────
def cmd_measure(a):
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    summ = OrderedDict()
    summ["_meta"] = {"date": date.today().isoformat(), "tool": "docker scout quickview", "label": a.label or ""}
    bad = 0
    none = 0
    for ref in a.images:
        counts, txt = quickview(ref)
        name = a.name_map.get(ref) if a.name_map else None
        name = name or short(ref)
        io.open(os.path.join(out, name + ".qv.txt"), "w", encoding="utf-8").write(txt)
        # 못 잰 대상도 summary.json 에 남긴다 — 빠지면 합계 · compare 가 "0" 처럼 보인다
        if counts == NO_PKGS:
            summ[name] = {"ref": ref, "counts": None, "status": "잴 꾸러미 없음"}
            print("%-28s 잴 꾸러미 없음 — 의존성 파일 0개, 0건이 아님(%s.qv.txt)" % (name, name))
            none += 1
            continue
        if counts is None:
            summ[name] = {"ref": ref, "counts": None, "status": "못 읽음"}
            print("%-28s 못 읽음(%s.qv.txt)" % (name, name))
            bad += 1
            continue
        summ[name] = {"ref": ref, "counts": counts}
        print("%-28s %dC %dH %dM %dL" % ((name,) + tuple(counts)))
    measured = [v["counts"] for k, v in summ.items() if k != "_meta" and v.get("counts")]
    tot = [sum(c[i] for c in measured) for i in range(4)]
    if measured:
        print("%-28s %dC %dH %dM %dL (합 %d · 잰 대상 %d개)" % (("합계",) + tuple(tot) + (sum(tot), len(measured))))
    else:
        print("%-28s 잰 대상 0개 — 숫자 없음" % "합계")
    if none or bad:
        print("  ⚠ 합계에 안 든 대상 — 잴 꾸러미 없음 %d · 못 읽음 %d. 이 대상들은 '0건' 으로 적지 않는다" % (none, bad))
    json.dump(summ, io.open(os.path.join(out, "summary.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print("→", os.path.join(out, "summary.json"))
    return 1 if bad else 0


def cmd_compare(a):
    b = json.load(io.open(a.before, encoding="utf-8"))
    f = json.load(io.open(a.after, encoding="utf-8"))
    bl = b.get("_meta", {}).get("label") or "전"
    fl = f.get("_meta", {}).get("label") or "후"
    if b.get("_meta", {}).get("date") != f.get("_meta", {}).get("date"):
        print("⚠ 잰 날이 다르다(%s / %s) — 같은 날 다시 재서 비교한다" % (b["_meta"].get("date"), f["_meta"].get("date")))
    names = [k for k in b if k != "_meta"] + [k for k in f if k != "_meta" and k not in b]
    print("| 대상 | %s 치명/고/중/낮음 | %s 치명/고/중/낮음 | 전 → 후(합) |" % (bl, fl))
    print("|---|---|---|---:|")
    tb = [0] * 4
    tf = [0] * 4
    # 못 잰 대상은 숫자 대신 까닭(잴 꾸러미 없음 · 못 읽음)을 적는다
    fmt = lambda d: " / ".join(map(str, d["counts"])) if d.get("counts") else (d.get("status") or "—")
    for n in names:
        db, df = b.get(n, {}), f.get(n, {})
        cb, cf = db.get("counts"), df.get("counts")
        for i in range(4):
            tb[i] += (cb or [0] * 4)[i]
            tf[i] += (cf or [0] * 4)[i]
        print("| %s | %s | %s | %s → **%s** |" % (n, fmt(db), fmt(df), sum(cb) if cb else "—", sum(cf) if cf else "—"))
    print("| **합계** | **%s** | **%s** | **%d → %d** |" % (" / ".join(map(str, tb)), " / ".join(map(str, tf)), sum(tb), sum(tf)))
    return 0


# ── classify ─────────────────────────────────────────────────────────────────
PKG_RE = re.compile(r"^\s*pkg:([a-z]+)/(?:[^/@]+/)?([^@]+)@(\S+)")
SEV_RE = re.compile(r"^\s*\S?\s*(CRITICAL|HIGH|MEDIUM|LOW|UNSPECIFIED)\s+(\S+)")
FIX_RE = re.compile(r"Fixed version\s*:\s*(.+?)\s*$")


def cmd_classify(a):
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    name = short(a.image)
    pkgs = OrderedDict()
    if is_dir(a.image):
        doc, err = trivy_dir(a.image)
        if doc is None:
            sys.exit("Trivy 실패: " + err[-500:])
        json.dump(doc, io.open(os.path.join(out, name + ".trivy.json"), "w", encoding="utf-8"), ensure_ascii=False)
        for r in doc.get("Results") or []:
            for v in r.get("Vulnerabilities") or []:
                key = (r.get("Type", "?"), v.get("PkgName"), v.get("InstalledVersion"))
                d = pkgs.setdefault(key, {"C": 0, "H": 0, "M": 0, "L": 0, "fixed": set(), "ids": []})
                d["CHML"[{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get(v.get("Severity"), 3)]] += 1
                d["ids"].append(v.get("VulnerabilityID"))
                fx = [x.strip() for x in (v.get("FixedVersion") or "").split(",") if x.strip()]
                # 고친 판이 여럿(판 줄기마다)이면 지금 판보다 큰 것 중 가장 작은 것
                cur = _vkey(v.get("InstalledVersion") or "0")
                up = [x for x in fx if _vkey(x) > cur] or fx
                d["fixed"].add(min(up, key=_vkey) if up else "not fixed")
        return classify_report(name, pkgs, out)
    with Target(a.image) as t:
        p = run(["docker", "scout", "cves", t], timeout=3600)
    txt = (p.stdout or "") + (p.stderr or "")
    io.open(os.path.join(out, name + ".cves.txt"), "w", encoding="utf-8").write(txt)
    cur = None
    sev = None
    for line in txt.splitlines():
        m = PKG_RE.match(line)
        if m:
            key = (m.group(1), unquote(m.group(2).split("?")[0]), unquote(m.group(3).split("?")[0]))
            cur = pkgs.setdefault(key, {"C": 0, "H": 0, "M": 0, "L": 0, "fixed": set(), "ids": []})
            continue
        m = SEV_RE.match(line)
        if m and cur is not None and re.match(r"(CVE|GHSA|DSA|USN|ALAS|RHSA)-", m.group(2)):
            sev = m.group(1)[0]
            cur[sev if sev in "CHML" else "L"] += 1
            cur["ids"].append(m.group(2))
            continue
        m = FIX_RE.search(line)
        if m and cur is not None:
            cur["fixed"].add(m.group(1).strip())
    # 정식 저장소 확인용 — 레지스트리 · 이 PC 이미지일 때만(sbom:// · archive:// 는 돌릴 컨테이너가 없다)
    img = a.image.split("://", 1)[1] if a.image.startswith(("registry://", "local://")) else (
        None if "://" in a.image else a.image)
    return classify_report(name, pkgs, out, image=img)


OS_TYPES = ("deb", "apk", "rpm")


def os_upgradable(image):
    """이미지의 **정식 저장소**에서 지금 올릴 수 있는 OS 꾸러미의 소스 이름들. 못 보면 None.

    ⚠ 스캐너의 "고친 판" 은 배포판 개발 줄기(alpine edge · debian sid)에만 있을 때가 있다 — 2026-12 실제로
      busybox · musl 이 그랬다(edge 1.38.0-r9 · 3.24 는 아직 1.37.0-r32). 그 판은 다시 구워도 안 들어온다.
    """
    script = (
        "if command -v apk >/dev/null 2>&1; then apk update -q >/dev/null 2>&1; "
        "apk list -u 2>/dev/null | sed -n 's/.*{\\(.*\\)}.*/\\1/p'; "
        "elif command -v apt-get >/dev/null 2>&1; then apt-get update -qq >/dev/null 2>&1; "
        "for b in $(apt list --upgradable 2>/dev/null | sed -n 's#/.*##p'); do "
        "dpkg-query -W -f='${source:Package}\\n' \"$b\" 2>/dev/null; done; "
        "else echo __unknown__; fi")
    p = run(["docker", "run", "--rm", "--user", "0", "--entrypoint", "sh", image, "-c", script], timeout=1800)
    if p.returncode or "__unknown__" in p.stdout:
        return None
    return {l.strip() for l in p.stdout.splitlines() if l.strip()}


def classify_report(name, pkgs, out, image=None):
    avail = None
    if image and any(k[0] in OS_TYPES for k in pkgs):
        avail = os_upgradable(image)
    rows = []
    for (typ, pn, pv), d in pkgs.items():
        n = d["C"] + d["H"] + d["M"] + d["L"]
        if not n:
            continue
        fx = sorted(d["fixed"])
        nf = [x for x in fx if x != "not fixed"]
        verdict = "올림: " + max(nf, key=_vkey) if nf and "not fixed" not in fx else (
            "일부 올림: " + max(nf, key=_vkey) if nf else "not fixed")
        if nf and typ in OS_TYPES and avail is not None and pn not in avail:
            verdict += " — ⚠ 이 이미지의 정식 저장소에는 아직 없음(개발 줄기에만) → 다시 구워도 안 걷힘"
        rows.append((typ, pn, pv, d["C"], d["H"], d["M"], d["L"], verdict))
    rows.sort(key=lambda r: (r[7] == "not fixed", r[0], -(r[3] * 1000 + r[4] * 100 + r[5] * 10 + r[6])))
    lines = ["# 취약 꾸러미 — %s (%s)" % (name, date.today().isoformat()), "",
             "| 종류 | 꾸러미 | 판 | 치명 | 고 | 중 | 낮음 | 조치 |", "|---|---|---|---:|---:|---:|---:|---|"]
    lines += ["| %s | %s | %s | %d | %d | %d | %d | %s |" % r for r in rows]
    up = [r for r in rows if r[7] != "not fixed" and "⚠" not in r[7]]
    lines += ["", "- 올릴 수 있는 것 %d개(%d건) · 고친 판 없음(정식 저장소 기준) %d개(%d건)" % (
        len(up), sum(sum(r[3:7]) for r in up), len(rows) - len(up), sum(sum(r[3:7]) for r in rows if r not in up)),
        ("- OS 꾸러미 정식 저장소 확인: %s" % ("했음(이미지 안 apk/apt)" if avail is not None else "못 함 — 이미지 안에서 apk policy / apt-cache policy 로 직접 본다"))
        if any(r[0] in OS_TYPES for r in rows) else "",
        "- 올림은 **고친 가장 작은 판**으로(큰 판 건너뛰기 금지 · references/image-fix.md) · not fixed 는 빼도 되는지 → 안 되면 발현 조건 문서"]
    md = os.path.join(out, name + ".classify.md")
    io.open(md, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("\n".join(lines))
    print("→", md)
    return 0


def _vkey(v):
    """판 비교용 열쇠 — 숫자 마디는 숫자로, 글자 마디는 글자로(서로 섞여도 비교가 되게)."""
    return [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.split(r"[.\-+~:]", v or "0")]


# ── sbom · validate ──────────────────────────────────────────────────────────
_SPDX = None


def spdx_ids():
    global _SPDX
    if _SPDX is None:
        _SPDX = set(json.load(io.open(os.path.join(SCHEMA_DIR, "spdx.schema.json"), encoding="utf-8"))["enum"])
    return _SPDX


def normalize_cyclonedx(doc):
    """docker scout 의 CycloneDX 를 공식 1.5 스키마에 맞춘다(내용은 그대로). 고친 수를 돌려준다.
    1) 라이선스 id 가 SPDX 목록에 없으면(Artistic-dist · 'X WITH Y' 식 등) name 으로 옮긴다.
    2) dependencies 의 같은 ref 중복 · dependsOn 중복을 합친다.
    """
    ids = spdx_ids()
    n = [0]

    def fix(comps):
        for c in comps or []:
            for lic in c.get("licenses") or []:
                body = lic.get("license")
                if isinstance(body, dict) and "id" in body and body["id"] not in ids:
                    body["name"] = body.pop("id")
                    n[0] += 1
            fix(c.get("components"))

    fix(doc.get("components"))
    meta = (doc.get("metadata") or {}).get("component")
    if meta:
        fix([meta])
    deps = doc.get("dependencies")
    if deps:
        merged = OrderedDict()
        for d in deps:
            r = d.get("ref")
            if r in merged:
                n[0] += 1
            lst = merged.setdefault(r, [])
            for x in d.get("dependsOn") or []:
                if x in lst:
                    n[0] += 1
                else:
                    lst.append(x)
        doc["dependencies"] = [({"ref": r, "dependsOn": v} if v else {"ref": r}) for r, v in merged.items()]
    return n[0]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sbom_dir(ref, name, out):
    """소스 폴더 → syft 로 CycloneDX 1.5 · SPDX.
    구성품 0 이면: 의존성 파일이 아예 없으면 note 를 달아 정상으로(외부 구성품 0 · 잴 것 없음),
    있는데 0 이면 실패로 내고 0 짜리 파일은 지운다(거짓 0 SBOM 이 납품 폴더에 남지 않게)."""
    args = ["scan", "dir:/src", "-q",
            "-o", "cyclonedx-json@1.5=/out/%s.cdx.json" % name, "-o", "spdx-json=/out/%s.spdx.json" % name]
    for d in DIR_SKIP:
        args += ["--exclude", "./**/%s/**" % d]
    p = docker_on_dir(SYFT_IMG, dir_path(ref), args, out=out)
    path = os.path.join(out, name + ".cdx.json")
    if p.returncode or not os.path.exists(path) or not os.path.getsize(path):
        print("%s syft 실패: %s" % (name, (p.stderr or p.stdout).strip()[-300:]))
        return None
    doc = json.load(io.open(path, encoding="utf-8"))
    n = len(doc.get("components") or [])
    if not n:
        deps = dep_files(ref)
        if deps:
            print("%s 구성품 0 — 의존성 파일 %d개가 있는데 syft 가 못 읽었다(0 이 아니라 못 뽑은 것): %s"
                  % (name, len(deps), " · ".join(deps[:5])))
            for ext in ("cdx.json", "spdx.json"):
                p0 = os.path.join(out, "%s.%s" % (name, ext))
                if os.path.exists(p0):
                    os.remove(p0)
            return None
    fixed = normalize_cyclonedx(doc)
    json.dump(doc, io.open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    if not n:
        return {"cyclonedx": 0, "fixed": fixed, "note": NO_PKGS_NOTE}
    return {"cyclonedx": n, "fixed": fixed}


def cmd_sbom(a):
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    rows = []
    bad = 0
    for ref in a.images:
        name = short(ref)
        if is_dir(ref):
            counts = sbom_dir(ref, name, out)
            if counts is None:
                bad += 1
                continue
            if counts.get("note"):
                rows.append((name, 0, counts.get("fixed", 0), None, counts["note"]))
                print("%-28s 구성품 0 — 잴 꾸러미 없음(의존성 파일 0개 · 0건이 아님)" % name)
                continue
            vul, _ = quickview(ref)
            vul = None if vul == NO_PKGS else vul
            rows.append((name, counts.get("cyclonedx", 0), counts.get("fixed", 0), vul, None))
            print("%-28s 구성품 %s · 스키마 맞춤 %s곳 · %s(syft · Trivy)" % (
                name, counts.get("cyclonedx"), counts.get("fixed"), "%dC %dH %dM %dL" % tuple(vul) if vul else "취약점 못 셈"))
            continue
        with Target(ref, direct=True) as t:
            counts = {}
            for fmt, ext, key in (("cyclonedx", "cdx.json", "components"), ("spdx", "spdx.json", "packages")):
                path = os.path.join(out, "%s.%s" % (name, ext))
                p = run(["docker", "scout", "sbom", "--format", fmt, "-o", path, t], timeout=3600)
                if p.returncode or not os.path.exists(path):
                    print("%s %s 실패: %s" % (name, fmt, (p.stderr or p.stdout).strip()[-300:]))
                    bad += 1
                    continue
                doc = json.load(io.open(path, encoding="utf-8"))
                if fmt == "cyclonedx":
                    fixed = normalize_cyclonedx(doc)
                    json.dump(doc, io.open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
                    counts["fixed"] = fixed
                counts[fmt] = len(doc.get(key) or [])
        vul, _ = quickview(ref)
        rows.append((name, counts.get("cyclonedx", 0), counts.get("fixed", 0), vul, None))
        print("%-28s 구성품 %s · 스키마 맞춤 %s곳 · %s" % (name, counts.get("cyclonedx"), counts.get("fixed"),
                                                   "%dC %dH %dM %dL" % tuple(vul) if vul else "취약점 못 셈"))
    files = sorted(f for f in os.listdir(out) if f.endswith((".cdx.json", ".spdx.json")))
    idx = ["# 구성품 목록(SBOM) — %s" % (a.title or os.path.basename(out)), "",
           "- 뽑은 날 %s · 도구 이미지는 `docker scout sbom` · 소스 폴더는 syft(%s) · CycloneDX 1.5(`*.cdx.json`) · SPDX(`*.spdx.json`)"
           % (date.today().isoformat(), SYFT_IMG),
           "- CycloneDX 는 공식 스키마에 맞게 정리했다(라이선스 id → name · 의존 중복 합침 — 내용은 그대로).",
           "- 취약점 수는 **뽑은 날 잰 값**이다. DB 는 날마다 바뀐다.", "",
           "| 대상 | 구성품 | 치명 | 고 | 중 | 낮음 |", "|---|---:|---:|---:|---:|---:|"]
    notes = []
    for name, comp, _f, vul, note in rows:
        v = ["—"] * 4 if note else (vul or ["?"] * 4)
        idx.append("| %s | %s | %s | %s | %s | %s |" % ((name, comp) + tuple(v)))
        if note:
            notes.append("- %s: %s" % (name, note))
    if notes:
        idx += [""] + notes
    io.open(os.path.join(out, "INDEX.md"), "w", encoding="utf-8").write("\n".join(idx) + "\n")
    with io.open(os.path.join(out, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as fh:
        for f in files + ["INDEX.md"]:
            fh.write("%s  %s\n" % (sha256(os.path.join(out, f)), f))
    print("→", out, "(INDEX.md · SHA256SUMS) — 다음: python secsbom.py validate", out)
    return 1 if bad else 0


def cmd_validate(a):
    py = os.path.join(VENV_BIN, "python.exe" if os.name == "nt" else "python")
    if os.path.exists(py) and os.path.abspath(sys.executable).lower() != os.path.abspath(py).lower():
        return subprocess.call([py, os.path.abspath(__file__), "validate", a.folder])
    from jsonschema import Draft7Validator, FormatChecker
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT7
    names = ["bom-1.5.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"]
    schemas = {n: json.load(io.open(os.path.join(SCHEMA_DIR, n), encoding="utf-8")) for n in names}
    reg = Registry()
    for n, s in schemas.items():
        reg = reg.with_resource(n, Resource.from_contents(s, default_specification=DRAFT7))
    v = Draft7Validator(schemas["bom-1.5.schema.json"], registry=reg, format_checker=FormatChecker())
    files = sorted(glob.glob(os.path.join(a.folder, "*.cdx.json")))
    bad = 0
    for f in files:
        errs = list(v.iter_errors(json.load(io.open(f, encoding="utf-8"))))
        print(("정상  " if not errs else "비정상 %d " % len(errs)) + os.path.basename(f))
        for e in errs[:3]:
            print("    ", list(e.absolute_path)[:5], e.message[:160])
        bad += bool(errs)
    print("합계 %d개 · 정상 %d · 비정상 %d" % (len(files), len(files) - bad, bad))
    return 1 if bad or not files else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd")
    sp.add_parser("check")
    sp.add_parser("setup")
    p = sp.add_parser("sast")
    p.add_argument("repo")
    p.add_argument("--out", required=True)
    p.add_argument("--exclude", nargs="*", default=["tests", "test", "node_modules", ".venv", "dist", "build",
                                                   "test_*.py", "*_test.py", "conftest.py"])
    p.add_argument("--packs", nargs="*", help="semgrep 규칙 묶음을 직접 준다(기본: 언어를 보고 고름 + p/secrets p/owasp-top-ten)")
    p = sp.add_parser("measure")
    p.add_argument("images", nargs="+")
    p.add_argument("--out", required=True)
    p.add_argument("--label", default="")
    p = sp.add_parser("classify")
    p.add_argument("image")
    p.add_argument("--out", required=True)
    p = sp.add_parser("compare")
    p.add_argument("before")
    p.add_argument("after")
    p = sp.add_parser("sbom")
    p.add_argument("images", nargs="+")
    p.add_argument("--out", required=True)
    p.add_argument("--title", default="")
    p = sp.add_parser("validate")
    p.add_argument("folder")
    a = ap.parse_args()
    if not a.cmd:
        ap.print_help()
        return 2
    if a.cmd == "measure":
        a.name_map = None
    return globals()["cmd_" + a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
