"""Проверка положения карточек после прокрутки обзора на Windows."""
import ctypes as c
from ctypes import wintypes as w
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import zlib


def pixels(hwnd, width, height):
    from scroll import user
    # Захватываем только клиентскую область тестового окна.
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
    info = (c.c_int32 * 11)(40, width, -height, 32 << 16 | 1)
    bits = p()
    src = user.GetDC(hwnd)
    dst = gdi.CreateCompatibleDC(src)
    dib = gdi.CreateDIBSection(src, info, 0, c.byref(bits), None, 0)
    old = gdi.SelectObject(dst, dib)
    try:
        assert src and dst and old and bits.value
        assert gdi.BitBlt(dst, 0, 0, width, height, src, 0, 0, 0xCC0020)
        gdi.GdiFlush()
        rgba = bytearray(c.string_at(bits, width * height * 4))
        rgba[0::4], rgba[2::4] = rgba[2::4], rgba[0::4]
        rgba[3::4] = b'\xff'*(width*height)
        return [bytes(rgba[i:i+4*width]) for i in range(0,len(rgba),4*width)]
    finally:
        gdi.SelectObject(dst, old)
        gdi.DeleteObject(dib)
        gdi.DeleteDC(dst)
        user.ReleaseDC(hwnd, src)


def save(path, rows):
    def chunk(key, data):
        return struct.pack('>I',len(data))+key+data+struct.pack('>I',zlib.crc32(key+data))
    header = struct.pack('>IIBBBBB',len(rows[0])//4,len(rows),8,6,0,0,0)
    path.write_bytes(b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',header)+
                     chunk(b'IDAT',zlib.compress(b''.join(b'\0'+r for r in rows)))+chunk(b'IEND',b''))


def capture(exe, work, state, width, height):
    from scroll import user, window, press
    sample = work/'snapshot.json'
    sample.write_text(json.dumps(state),encoding="utf-8")
    cmd = [exe, '--ui-test', work, sample, 'scroll', '0']
    with subprocess.Popen(cmd, cwd=work, creationflags=subprocess.CREATE_NO_WINDOW) as proc:
        win = None
        while proc.poll() is None:
            win = window(proc.pid)
            if win:
                break
            time.sleep(.025)
        assert win
        hwnd = win[0]
        user.SetWindowPos.argtypes = [w.HWND,w.HWND,c.c_int,c.c_int,c.c_int,c.c_int,w.UINT]
        user.GetDpiForWindow.argtypes = [w.HWND]
        factor = user.GetDpiForWindow(hwnd)/96
        outer = w.RECT()
        assert user.GetWindowRect(hwnd,c.byref(outer))
        assert user.SetWindowPos(hwnd,None,0,0,round(width*factor)+outer.right-outer.left-win[1],
                                  round(height*factor)+outer.bottom-outer.top-win[2],0x16)
        time.sleep(.45)
        _, width, height = window(proc.pid)
        at = w.POINT(int(width*.6),int(height*.65))
        absolute = w.POINT(at.x,at.y)
        assert user.ClientToScreen(hwnd,c.byref(absolute))
        press(hwnd,512,0,at)
        # На ширине 720 px CPU и память расположены друг под другом.
        # Прокручиваем и эту более длинную страницу до нижнего края.
        for _ in range(36 if width / factor < 830 else 19):
            press(hwnd,522,(-120 & 65535)<<16,absolute)
            time.sleep(.022)
        press(hwnd,512,0,w.POINT(4,4))
        time.sleep(.61)
        frame = pixels(hwnd,width,height)
        assert proc.wait(6) == 0
        return frame, factor


def check_cards(frame, scale, size, count):
    """Проверяем снимок RGBA при нижнем положении прокрутки в тёмной теме."""
    width, height = size
    assert abs(len(frame) - height * scale) <= 2, (size, count, 'Высота окна')
    assert abs(len(frame[0]) // 4 - width * scale) <= 2, (size, count, 'Ширина окна')

    # Panel, Overview и SectionLink в логических пикселях. Внизу остаются
    # строка сервисов, подпись, два промежутка и внешнее поле.
    gap, padding = 18, 2
    rail = 76 if width < 1000 else 228
    gutter = 14 if width < 1090 else 31
    viewport = min(1440, width - rail - 2 * gutter)
    start = rail + (width - rail - viewport) / 2 + padding
    available = viewport - 2 * padding
    bottom = height - (78 + 48 + 2 * gap + padding)
    if viewport < 740:
        cards = [(start, bottom - 216 - gap - 352, available, 352),
                 (start, bottom - 216, available, 216)]
    else:
        left = round((available - gap) * .56)
        cards = [(start, bottom - 352, left, 352),
                 (start + left + gap, bottom - 352, available - left - gap, 352)]

    def region(x, y, w, h):
        for line in frame[round(y*scale):round((y+h)*scale)]:
            for offset in range(4*round(x*scale), 4*round((x+w)*scale), 4):
                yield line[offset:offset+3]

    # D.focus (#9fdfe1), D.ink (#e7ecef), D.dim (#92a0a9) и D.line
    # (#253039). Сглаживание смешивает цвета с фоном карточки.
    for x, y, w, h in cards:
        context = (size, count, x, y)
        icon = region(x + 23, y + 22, 22, 24)
        assert sum(r > 145 and g - r > 45 and b > 190 for r, g, b in icon) >= 12 * scale**2, (context, 'Значок')
        title = region(x + 54, y + 22, 156, 24)
        assert sum(r >= 174 and b >= 190 and b - r < 25 for r, g, b in title) >= 85 * scale**2, (context, 'Заголовок')
        arrow = region(x + w - 44, y + 22, 24, 24)
        assert sum(r > 115 and b - r > 12 for r, g, b in arrow) >= 6 * scale**2, (context, 'Стрелка')
        for border in (y, y + h - 1):
            for point in (x + 50, x + w - 50):
                edge = region(point, border - 2, 1, 5)
                assert any(25 <= r <= 42 and 33 <= g <= 54 and 35 < b <= 64
                           for r, g, b in edge), (context, 'Рамка', point, border)


if __name__ == '__main__':
    source = Path(sys.argv[1]).resolve(strict=True)
    data = json.loads(Path(sys.argv[2]).read_bytes())
    folder = Path(sys.argv[3]).resolve()
    folder.mkdir(exist_ok=True,parents=True)
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        work = Path(temp)
        exe = work/'R2W.exe'
        exe.write_bytes(source.read_bytes())
        for size in [(1180, 780), (720, 880), (1320, 840)]:
            for count in (2, 4, 0, 1):
                activity = [dict(r, host='long-label-'*7+'example.org' if count == 2 else 'host.test',
                                 attempt=25, ms=5471) for r in data['activity'][:count]]
                frame, scale = capture(exe, work, dict(data, activity=activity, outcomes=[]), *size)
                save(folder / f'{size[0]}-{count}.png', frame)
                check_cards(frame, scale, size, count)
                print(size, count, 'Обе карточки на месте', flush=True)
