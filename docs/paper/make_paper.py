"""Builds docs/Uno_Secure_IoT_Paper.pdf from paper.html + real captured output.

    python docs/paper/make_paper.py            (re-uses captures/*.txt)
    python docs/paper/make_paper.py --capture  (re-runs build, tests, system test first)

Terminal figures are the literal output of the commands, stored in
docs/paper/captures/. The HTML is printed to PDF with Microsoft Edge in
headless mode (Chrome works too: set BROWSER).
"""
import html
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
CAP = os.path.join(HERE, "captures")
OUT = os.path.join(os.path.dirname(HERE), "Uno_Secure_IoT_Paper.pdf")


def capture():
    venv_py = os.path.join(os.environ["USERPROFILE"], "venvs", "uno-iot", "Scripts", "python.exe")
    py = venv_py if os.path.exists(venv_py) else sys.executable
    runs = [("build.txt", [sys.executable, os.path.join(ROOT, "firmware", "build.py")]),
            ("unit.txt", [sys.executable, os.path.join(ROOT, "tests", "run_tests.py")]),
            ("system.txt", [py, os.path.join(ROOT, "host", "test_system.py")])]
    for name, cmd in runs:
        print("capturing", name)
        r = subprocess.run(cmd, capture_output=True, text=True)
        open(os.path.join(CAP, name), "w", encoding="utf-8", newline="\n").write(r.stdout + r.stderr)
    log = os.path.join(os.environ.get("TEMP", ""), "uno_gateway.log")
    if os.path.exists(log):
        shutil.copy(log, os.path.join(CAP, "gateway.txt"))


def term(lines, title):
    body = []
    for l in lines:
        e = html.escape(l.rstrip("\n"))
        e = re.sub(r"\bPASS\b", '<span class="ok">PASS</span>', e)
        e = re.sub(r"\bFAIL\b", '<span class="no">FAIL</span>', e)
        e = re.sub(r"^(\[.*\])$", r'<span class="hd">\1</span>', e)
        body.append(e)
    return '<div class="term"><div class="bar"><i></i><i></i><i></i><span>%s</span></div><pre>%s</pre></div>' % (
        html.escape(title), "\n".join(body))


def read(name):
    return open(os.path.join(CAP, name), encoding="utf-8", errors="replace").read().splitlines()


def fig_unit():
    u = read("unit.txt")
    keep = []
    for l in u:
        if l.startswith(("In file", "C:", "  ", "   |", "      |")) and "PASS" not in l and "FAIL" not in l:
            continue
        if "warning" in l or "note:" in l or "^" in l:
            continue
        keep.append(l)
    # compact: section headers, a few lines per section, totals
    out, n = [], 0
    for l in keep:
        if l.startswith("["):
            out.append(l); n = 0; continue
        if "PASS" in l or "FAIL" in l:
            n += 1
            if n <= 3 or "EDHOC" in l or "message_2" in l or "C.7" in l or "C.8" in l:
                out.append(l)
            elif n == 4:
                out.append("  ...")
            continue
        if l.strip() and not l.startswith("=="):
            out.append(l)
    return term([l for l in out if l.strip()][:62], "python tests\\run_tests.py")


def fig_system():
    s = [l for l in read("system.txt") if l.strip()]
    return term(s, "python host\\test_system.py")


def fig_gateway():
    g = read("gateway.txt")
    start = next((i for i, l in enumerate(g) if "len=6" in l and "POST" in l and "OSCORE" not in l), 0)
    return term(g[start:start + 10], "python host\\gateway.py --link tcp:127.0.0.1:5678")


def fig_build():
    b = [l for l in read("build.txt") if l.strip() and not l.startswith(("avr-gcc", "avr-objcopy"))]
    return term(["> python firmware\\build.py"] + b, "Windows PowerShell")


def main():
    if "--capture" in sys.argv:
        capture()
    src = open(os.path.join(HERE, "paper.html"), encoding="utf-8").read()
    src = src.replace("<!--FIG_UNIT-->", fig_unit()).replace("<!--FIG_SYSTEM-->", fig_system())
    src = src.replace("<!--FIG_GATEWAY-->", fig_gateway()).replace("<!--FIG_BUILD-->", fig_build())
    built = os.path.join(HERE, "paper_built.html")
    open(built, "w", encoding="utf-8").write(src)
    browser = os.environ.get("BROWSER") or next(
        (p for p in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                     r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                     r"C:\Program Files\Google\Chrome\Application\chrome.exe") if os.path.exists(p)), None)
    if not browser:
        sys.exit("no Edge/Chrome found; open %s and print it to PDF" % built)
    subprocess.run([browser, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                    "--print-to-pdf=" + OUT, "file:///" + built.replace("\\", "/")], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("wrote", OUT)


if __name__ == "__main__":
    main()
