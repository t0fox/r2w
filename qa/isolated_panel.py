"""Запуск portable в одноразовом профиле AppContainer без сетевых возможностей."""
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

root = Path(__file__).resolve().parents[1]
src = Path(sys.argv[1] if len(sys.argv)>1 else root/"build/portable/R2W.exe").resolve(strict=True)
userenv = c.WinDLL("userenv",use_last_error=True)
kernel = c.WinDLL("kernel32",use_last_error=True)
security = c.WinDLL("advapi32",use_last_error=True)
profile = "R2W.Test."+uuid.uuid4().hex


class Startup(c.Structure):
    _fields_ = [("cb", w.DWORD), ("reserved", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR),
                ("layout", w.DWORD*7), ("flags", w.DWORD), ("show", w.WORD), ("cbReserved", w.WORD),
                ("pReserved", c.c_void_p), ("io", w.HANDLE*3), ("attributes", c.c_void_p)]


class Process(c.Structure):
    _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]


class Capabilities(c.Structure):
    _fields_ = [("sid", c.c_void_p), ("caps", c.c_void_p), ("count", w.DWORD), ("reserved", w.DWORD)]


def check(ok):
    if not ok:
        raise c.WinError(c.get_last_error())


def launch(directory, sid):
    exe=directory/"R2W.exe"
    shutil.copyfile(src,exe)
    shots=directory/"shots"
    shots.mkdir()
    name=w.LPWSTR()
    check(security.ConvertSidToStringSidW(sid,c.byref(name)))
    try:
        # Меняем разрешения только новой папки, куда этот тест записывает кадры.
        subprocess.run(["icacls",str(shots),"/grant",f"*{name.value}:(OI)(CI)M","/setintegritylevel","(OI)(CI)L"],check=True,stdout=subprocess.DEVNULL)
    finally:
        kernel.LocalFree(name)
    info=Startup()
    info.cb=c.sizeof(info)
    size=c.c_size_t()
    kernel.InitializeProcThreadAttributeList(None,1,0,c.byref(size))
    attributes=c.create_string_buffer(size.value)
    check(kernel.InitializeProcThreadAttributeList(attributes,1,0,c.byref(size)))
    info.attributes=c.addressof(attributes)
    caps=Capabilities(sid,None,0,0)
    proc=Process()
    log=(directory/"test.log").open("wb")
    os.set_inheritable(log.fileno(),True)
    info.flags=0x100
    info.io[1]=info.io[2]=msvcrt.get_osfhandle(log.fileno())
    try:
        # PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, пустой список разрешений.
        check(kernel.UpdateProcThreadAttribute(attributes,0,0x20009,c.byref(caps),c.sizeof(caps),None,None))
        cmd=c.create_unicode_buffer(subprocess.list2cmdline([str(exe),"--ui-test",str(directory/"shots")]))
        check(kernel.CreateProcessW(str(exe),cmd,None,None,True,0x80000,None,str(directory),c.byref(info),c.byref(proc)))
    finally:
        kernel.DeleteProcThreadAttributeList(attributes)
    handle=w.HANDLE(proc.process)
    try:
        token=w.HANDLE()
        check(security.OpenProcessToken(handle,8,c.byref(token)))
        try:
            isolated=w.DWORD()
            length=w.DWORD()
            check(security.GetTokenInformation(token,29,c.byref(isolated),4,c.byref(length)))
            assert isolated.value==1, "Процесс запущен вне контейнера"
        finally:
            kernel.CloseHandle(token)
        assert kernel.WaitForSingleObject(handle,45000)==0, "Истёк срок проверки"
        result=w.DWORD()
        check(kernel.GetExitCodeProcess(handle,c.byref(result)))
        log.close()
        if result.value:
            print((directory/"test.log").read_text(encoding="utf-8",errors="replace")[-800:])
            print([x.name for x in directory.iterdir()])
        assert result.value==0, f"Код завершения {result.value:#x}"
    finally:
        kernel.CloseHandle(w.HANDLE(proc.thread))
        kernel.CloseHandle(handle)
    frames=json.loads((directory/"shots/report.json").read_text())
    assert len(frames)==20
    record=dict(sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),os=sys.getwindowsversion().build,
                app_container=True,capabilities=0,frames=len(frames))
    (root/"build/slint-isolated.json").write_text(json.dumps(record,indent=2)+"\n", encoding="utf-8")
    print(record)


if __name__=="__main__":
    sid=c.c_void_p()
    status=userenv.CreateAppContainerProfile(profile,profile,profile,None,0,c.byref(sid))
    if status:
        raise OSError(f"Создание профиля {status & 0xffffffff:#x}")
    try:
        work=Path(os.environ["LOCALAPPDATA"])/"Packages"/profile/"LocalState"
        work.mkdir(parents=True,exist_ok=True)
        launch(work,sid)
    finally:
        security.FreeSid(sid)
        status=userenv.DeleteAppContainerProfile(profile)
        if status:
            raise OSError(f"Удаление тестового профиля {status & 0xffffffff:#x}")
