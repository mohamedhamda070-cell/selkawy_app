import re, subprocess, sys, time

PAT = {
    'explain': re.compile(r'^\u0633\u0645\u0627\u062d$'),
    'allow': re.compile(r'^(allow|allow all|while using the app|only this time|ok|got it)$', re.I),
    'toggle': re.compile(r'alarm|reminder', re.I),
    'quran': re.compile(r'^\u0627\u0644\u0642\u0631\u0622\u0646$'),
    'download': re.compile(r'^(\u2b13|\u062a\u0646\u0632\u064a\u0644)$'),
}


def dump():
    subprocess.run(['adb', 'shell', 'uiautomator', 'dump', '/sdcard/ui.xml'], capture_output=True, text=True, timeout=25)
    return subprocess.run(['adb', 'shell', 'cat', '/sdcard/ui.xml'], capture_output=True, text=True, timeout=25).stdout


def nodes(x):
    for m in re.finditer(r'<node[^>]*>', x):
        tag = m.group(0)
        t = re.search(r' text="([^"]*)"', tag)
        d = re.search(r' content-desc="([^"]*)"', tag)
        b = re.search(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', tag)
        c = re.search(r'checkable="(\w+)" checked="(\w+)"', tag)
        if not b:
            continue
        label = ((t.group(1) if t else '') + ' ' + (d.group(1) if d else '')).strip()
        yield label, tuple(int(v) for v in b.groups()), (c.groups() if c else None)


key = sys.argv[1]
limit = float(sys.argv[2]) if len(sys.argv) > 2 else 20.0
end = time.time() + limit
while time.time() < end:
    page = dump()
    hit = None
    for label, box, chk in nodes(page):
        if PAT[key].search(label):
            hit = (label, box)
            break
        if key == 'toggle' and chk and chk[0] == 'true' and chk[1] == 'false':
            hit = (label, box)
            break
    if hit:
        x1, y1, x2, y2 = hit[1]
        subprocess.run(['adb', 'shell', 'input', 'tap', str((x1 + x2) // 2), str((y1 + y2) // 2)], timeout=25)
        print('tapped', repr(hit[0]))
        sys.exit(0)
    time.sleep(2)
print('not found', key)
sys.exit(1)
