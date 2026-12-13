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

from scroll import user, window, press


def pixels(hwnd, width, height):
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
        for _ in range(19):
            press(hwnd,522,(-120 & 65535)<<16,absolute)
            time.sleep(.032)
        press(hwnd,512,0,w.POINT(4,4))
        time.sleep(.61)
        frame = pixels(hwnd,width,height)
        assert proc.wait(6) == 0
        return frame, factor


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
                # При нижней позиции прокрутки проверяем и высоту рамок, и видимость
                # обеих иконок и заголовков. Число и длина строк на них не влияют.
                def bright(x, y, w, h):
                    y += len(frame) / scale
                    return sum(v > 145 for line in frame[round(y*scale):round((y+h)*scale)]
                               for v in line[4*round(x*scale):4*round((x+w)*scale):4])

                if size[0] == 720:
                    cards = [(92, 612, -750, 352), (92, 612, -380, 216)]
                else:
                    width = round((size[0]-312)*.56)
                    cards = [(261, width, -516, 352),
                             (279+width, size[0]-312-width, -516, 352)]
                for x, card_width, y, h in cards:
                    assert bright(x+23, y+21, 24, 26) >= 12, (size, count, 'Значок')
                    assert bright(x+70, y+20, card_width-100, 28) >= 85, (size, count, 'Заголовок')
                    for border in [y, y+h-1]:
                        top = len(frame)+round(border*scale)
                        assert any(line[4*round((x+50)*scale)+2] > 35
                                   for line in frame[top-2:top+3]), (size, count, border)
                print(size, count, 'Обе карточки на месте', flush=True)
