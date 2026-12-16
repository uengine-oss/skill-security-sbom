"""문장 끝 '~다' → 개조식 '~함 · ~임 · ~음'. 사용: python tone.py <파일…> [--apply]
문장 끝 = 낱말 끝 '다' 뒤에 (공백 0개 이상) 문장 부호 · 괄호 · 따옴표 · 줄 끝이 오는 자리.
건너뜀: 코드 블록(```) · 인라인 코드(`…`) 안 · 조사 '마다'(코일마다 · 날마다).
"""
import bisect
import re
import sys
sys.stdout.reconfigure(encoding="utf-8")

JONG = ['', 'ㄱ', 'ㄲ', 'ㄳ', 'ㄴ', 'ㄵ', 'ㄶ', 'ㄷ', 'ㄹ', 'ㄺ', 'ㄻ', 'ㄼ', 'ㄽ', 'ㄾ', 'ㄿ', 'ㅀ', 'ㅁ', 'ㅂ', 'ㅄ', 'ㅅ', 'ㅆ', 'ㅇ', 'ㅈ', 'ㅊ', 'ㅋ', 'ㅌ', 'ㅍ', 'ㅎ']
M = JONG.index('ㅁ')
N = JONG.index('ㄴ')
# ㄹ 줄기(돌다 · 열다 · 만들다 …)는 ㄴ다 앞에서 ㄹ 이 빠진다 — 명사형은 ㄻ
L_STEM = {'돈다': '돎', '연다': '엶', '만든다': '만듦', '닿는다': '닿음'}
# ㅂ 불규칙 · 그 밖에 손으로 정한 것
FIX = {'어렵다': '어려움', '쉽다': '쉬움', '가깝다': '가까움', '무겁다': '무거움', '가볍다': '가벼움', '길다': '긺', '멀다': '멂', '다르다': '다름', '아니다': '아님', '크다': '큼', '쓰다': '씀'}

def is_h(c):
    return '가' <= c <= '힣'

def jong(c):
    return (ord(c) - 0xAC00) % 28

def set_jong(c, j):
    b = ord(c) - 0xAC00
    return chr(0xAC00 + b - b % 28 + j)

# 백틱은 끝 표시에서 뺀다 — 코드 밖의 '다' 뒤 백틱은 여는 백틱이라 문장이 이어진다("코일마다 `SELECT` 로").
END = re.compile(r'다(?=\s*(?:$|[.)\],·—→(|:;/"\'*!?」』>\n\\]))')
# 코드 블록 · 인라인 코드 — 안의 '다' 는 예시 · 명령이라 바꾸지 않는다("`~했다 · ~한다` 로 끝내지 않는다").
CODE = re.compile(r'```.*?(?:```|\Z)|`[^`\n]*`', re.S)
# '다' 로 끝나지만 서술어가 아닌 낱말 끝(조사)
NOT_END = ('마다',)


def code_spans(text):
    starts, ends = [], []
    for m in CODE.finditer(text):
        starts.append(m.start())
        ends.append(m.end())
    return starts, ends


def in_code(i, spans):
    starts, ends = spans
    k = bisect.bisect_right(starts, i) - 1
    return k >= 0 and i < ends[k]

def convert_word(w):
    """w = 낱말(마지막 글자 '다')"""
    for k, v in {**L_STEM, **FIX}.items():
        if w.endswith(k):
            return w[: -len(k)] + v
    if len(w) < 2 or w.endswith('니다'):
        return None                              # 합니다 · 입니다 는 그대로
    s = w[-2]
    if not is_h(s):
        return None
    if s == '는' and len(w) >= 3 and is_h(w[-3]) and jong(w[-3]):
        return w[:-2] + '음'                      # 않는다 → 않음
    j = jong(s)
    if j == N:
        return w[:-2] + set_jong(s, M)           # 한다 → 함
    if j:
        return w[:-1] + '음'                      # 했다 → 했음 · 없다 → 없음
    if s in ('하', '되'):
        return w[:-2] + set_jong(s, M)           # 필요하다 → 필요함 · 되다 → 됨
    if s == '이':
        return w[:-2] + '임'                      # 이다 → 임
    return w[:-1] + '임'                          # 상수다 → 상수임(이다 줄임)

def run(text, log):
    out, last = [], 0
    spans = code_spans(text)
    for m in END.finditer(text):
        i = m.start()
        if i == 0 or not is_h(text[i - 1]) or in_code(i, spans):
            continue
        k = i
        while k > 0 and is_h(text[k - 1]):
            k -= 1
        w = text[k:i + 1]
        if w.endswith(NOT_END):
            continue
        r = convert_word(w)
        if not r:
            continue
        log.append((w, r, text[max(0, k - 12):i + 6].replace('\n', ' ')))
        out.append(text[last:k]); out.append(r); last = i + 1
    out.append(text[last:])
    return ''.join(out)

if __name__ == '__main__':
    apply = '--apply' in sys.argv
    for f in [a for a in sys.argv[1:] if not a.startswith('--')]:
        t = open(f, encoding='utf-8').read()
        log = []
        n = run(t, log)
        from collections import Counter
        c = Counter((a, b) for a, b, _ in log)
        print(f'== {f}: {len(log)}')
        for (a, b), k in sorted(c.items(), key=lambda x: -x[1]):
            print(f'  {a} → {b}  ×{k}')
        if apply:
            open(f, 'w', encoding='utf-8').write(n)
