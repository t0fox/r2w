"""Замеряем прокрутку в отдельном окне без IPC и вмешательства в текущий сеанс R2W."""
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

user = c.WinDLL("user32", use_last_error=True)
enum = c.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
user.EnumWindows.argtypes = [enum, w.LPARAM]
user.PostMessageW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
user.GetWindowThreadProcessId.argtypes = [w.HWND, c.POINTER(w.DWORD)]
user.GetClientRect.argtypes = [w.HWND, c.POINTER(w.RECT)]
user.ClientToScreen.argtypes = [w.HWND, c.POINTER(w.POINT)]
user.IsWindowVisible.argtypes = [w.HWND]
user.SetProcessDpiAwarenessContext(c.c_void_p(-4))


def window(pid):
    found = []

    @enum
    def check(hwnd, _):
        owner, box = w.DWORD(), w.RECT()
        user.GetWindowThreadProcessId(hwnd, c.byref(owner))
        if (owner.value == pid and user.IsWindowVisible(hwnd)
                and user.GetClientRect(hwnd, c.byref(box)) and box.right > 500):
            found.append((hwnd, box.right, box.bottom))
        return True

    user.EnumWindows(check, 0)
    return found[0] if found else None


def press(hwnd, msg, value, point):
    if not user.PostMessageW(hwnd, msg, value, (point.x & 65535) | ((point.y & 65535) << 16)):
        raise c.WinError(c.get_last_error())


def measure(hwnd, width, height):
    # Читаем узкую полосу клиентской области. Доступ к рабочему столу не нужен.
    gdi = c.WinDLL("gdi32", use_last_error=True)
    h, i, p = w.HANDLE, c.c_int, c.c_void_p
    for lib, name, args, result in [
        (user, 'GetDC', [h], h), (user, 'ReleaseDC', [h, h], i),
        (gdi, 'CreateCompatibleDC', [h], h), (gdi, 'CreateDIBSection', [h, p, w.UINT, p, h, w.DWORD], h),
        (gdi, 'SelectObject', [h, h], h), (gdi, 'DeleteObject', [h], w.BOOL),
        (gdi, 'DeleteDC', [h], w.BOOL), (gdi, 'BitBlt', [h, i, i, i, i, h, i, i, w.DWORD], w.BOOL)
    ]:
        fn = getattr(lib, name)
        fn.argtypes, fn.restype = args, result
    cursor = w.POINT(round(width * .76), round(height * .78))
    screen = w.POINT(cursor.x, cursor.y)
    assert user.ClientToScreen(hwnd, c.byref(screen))
    press(hwnd, 512, 0, cursor)
    time.sleep(.56)
    x, y = int(width * .80), int(height * .56)
    rows = int(height * .36)
    info = (c.c_int32 * 11)(40, 16, -rows, 32 << 16 | 1)
    bits = p()
    src = user.GetDC(hwnd)
    dst = gdi.CreateCompatibleDC(src)
    dib = gdi.CreateDIBSection(src, info, 0, c.byref(bits), None, 0)
    old = gdi.SelectObject(dst, dib)
    times, last = [], None
    try:
        assert src and dst and old and bits.value
        start = time.perf_counter()
        step = 0
        while (t := time.perf_counter() - start) < 2.13:
            if step < 18 and t >= step * .1:
                # Шесть щелчков вниз, шесть вверх, ещё шесть вниз.
                press(hwnd, 512, 0, cursor)
                delta = 120 if 6 <= step < 12 else -120
                press(hwnd, 522, (delta & 65535) << 16, screen)
                step += 1
            if not gdi.BitBlt(dst, 0, 0, 16, rows, src, x, y, 0xCC0020):
                raise c.WinError(c.get_last_error())
            gdi.GdiFlush()
            pixels = c.string_at(bits, rows * 16 * 4)
            if last != pixels:
                times.append(t * 1000)
                last = pixels
            time.sleep(.001)
    finally:
        gdi.SelectObject(dst, old)
        gdi.DeleteObject(dib)
        gdi.DeleteDC(dst)
        user.ReleaseDC(hwnd, src)
    # Отсчитываем от исходного кадра до последнего щелчка, включая паузы на краях.
    active = [0.] + [t for t in times[1:] if t < 1700] + [1700.]
    gaps = sorted(b-a for a, b in zip(active, active[1:]))
    return dict(width=width, height=height, steps=step, changes=len(times)-1,
                median_ms=round(statistics.median(gaps), 2),
                p95_ms=round(gaps[int(len(gaps)*.95)], 2), max_ms=round(max(gaps), 2))


def main():
    src = Path(sys.argv[1]).resolve(strict=True)
    fixture = Path(sys.argv[2]).resolve(strict=True)
    root = Path(__file__).resolve().parents[1]
    result = dict(sha256=hashlib.sha256(src.read_bytes()).hexdigest(), runs=[])
    with tempfile.TemporaryDirectory(dir=root / "build", prefix="wheel-") as work:
        exe = Path(work) / "R2W.exe"
        exe.write_bytes(src.read_bytes())
        for mode in sys.argv[3:] or ["0", "7", "3"]:
            cmd = [exe, "--ui-test", work, fixture, "scroll", mode]
            with subprocess.Popen(cmd, cwd=work, creationflags=subprocess.CREATE_NO_WINDOW) as proc:
                start = time.perf_counter()
                while proc.poll() is None and time.perf_counter() - start < 5:
                    win = window(proc.pid)
                    if win:
                        break
                    time.sleep(.025)
                else:
                    raise RuntimeError(f"Окно не готово, код выхода {proc.poll()}")
                record = dict(page=int(mode), **measure(*win))
                assert proc.wait(8) == 0
            print(record, flush=True)
            result["runs"].append(record)
    (root / "build/scroll.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
    for run in result["runs"]:
        assert run["steps"] == 18 and run["changes"] >= 12 and run["max_ms"] < 1000, run


if __name__ == "__main__":
    main()
