Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!include "FileFunc.nsh"
!define APP "R2W Desktop"
!define SCM "R2WDesktop"
!define UNKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\R2WDesktop"
!define WV "SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
!define BIN "..\target\x86_64-pc-windows-msvc\release"
!define MUI_ICON "..\desktop\icons\icon.ico"
!define MUI_UNICON "..\desktop\icons\icon.ico"
Name "${APP}"
!ifdef R2W_ROLLBACK_TEST
OutFile "..\build\failed-update.exe"
!else
OutFile "..\dist\R2W-Desktop-x64.exe"
!endif
RequestExecutionLevel user
ManifestDPIAware true
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show
!define VERSION "0.1.0"
BrandingText "R2W Desktop ${VERSION}"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "Установка R2W Desktop"
!define MUI_WELCOMEPAGE_TEXT "Выберите папку для установки панели и службы. Установка начнётся только после нажатия кнопки «Установить».$\r$\n$\r$\nДля обычного запуска используйте ярлык R2W Desktop в меню «Пуск» или на рабочем столе."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!define MUI_DIRECTORYPAGE_TEXT_TOP "Выберите отдельную папку на локальном диске. При изменении пути программа перенесёт настройки и каталог. Для службы нужна защищённая папка."
!define MUI_PAGE_CUSTOMFUNCTION_LEAVE CheckLocation
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Открыть R2W Desktop"
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchApp
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Russian"
Var HadOld
Var NewService
Var Failure
Var StageCode
Var Mutex
Var Old
Var Relocate
Var ChangedPath
Var PriorVersion

!macro Init
  SetRegView 64
  SetShellVarContext all

  System::Call 'kernel32::CreateMutexW(p0,i0,w "Global\R2WDesktopSetup")p.r0 ?e'
  Pop $1
  StrCpy $Mutex $0
  ${If} $1 = 183
  ${OrIf} $0 = 0
    SetErrorLevel 12
    Abort
  ${EndIf}
!macroend
Function LaunchApp
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\app\r2w-desktop.exe"'
FunctionEnd

Function .onInit
  SetRegView 64
  ReadRegStr $Old HKLM "${UNKEY}" "InstallLocation"
  ReadRegStr $PriorVersion HKLM "${UNKEY}" "DisplayVersion"
  ${If} $PriorVersion != ""
  ${AndIf} $Old == ""
    ; До версии 0.1.11 включительно путь был фиксированным.
    StrCpy $Old "$PROGRAMFILES64\R2W Desktop"
  ${EndIf}
  ${If} $INSTDIR == ""
    StrCpy $INSTDIR $Old
    ${If} $INSTDIR == ""
      StrCpy $INSTDIR "$PROGRAMFILES64\R2W Desktop"
    ${EndIf}
  ${EndIf}
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/ELEVATED" $R1
  ${If} ${Errors}
  ${AndIfNot} ${Silent}
  ${AndIf} $PriorVersion == "${VERSION}"
  ${AndIf} ${FileExists} "$Old\app\r2w-desktop.exe"
    MessageBox MB_YESNOCANCEL|MB_ICONQUESTION "R2W Desktop ${VERSION} уже установлен.$\r$\n$\r$\nДа — открыть программу.$\r$\nНет — выбрать другую папку или восстановить установку." IDYES launch IDNO repair
    Quit
    launch:
    StrCpy $INSTDIR "$Old"
    Call LaunchApp
    Quit
    repair:
  ${EndIf}
  UserInfo::GetAccountType
  Pop $0
  ${If} $0 != "Admin"
    IfSilent noAdmin
    ClearErrors
    ${GetOptions} $R0 "/ELEVATED" $R1
    IfErrors +2
    Goto noAdmin
    ExecShellWait "runas" "$EXEPATH" "/ELEVATED"
    Quit
    noAdmin:
    SetErrorLevel 740
    Abort
  ${EndIf}
  !insertmacro Init
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Нужна Windows x64." /SD IDOK
    Abort
  ${EndIf}
  ; Драйвер может принадлежать неопубликованной сборке разработчика.
  ReadRegStr $0 HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\R2ODesktop" "DisplayName"
  ${If} $0 != ""
    MessageBox MB_ICONSTOP "Сначала удалите тестовую версию R2O Desktop через параметры Windows." /SD IDOK
    SetErrorLevel 13
    Abort
  ${EndIf}
  InitPluginsDir
  File /oname=$PLUGINSDIR\r2w-folder.exe "${BIN}\r2w-folder.exe"
FunctionEnd

Function CheckLocation
  ClearErrors
  ExecWait '"$PLUGINSDIR\r2w-folder.exe" check "$INSTDIR" "$Old"' $0
  ${If} ${Errors}
  ${OrIf} $0 != 0
    MessageBox MB_ICONEXCLAMATION "Для службы выберите новую отдельную папку на локальном диске, например D:\R2W Desktop. Путь не должен проходить через ссылки или доступные для замены каталоги. Код $0."
    Abort
  ${EndIf}
FunctionEnd

Function un.onInit
  SetRegView 64
  ReadRegStr $INSTDIR HKLM "${UNKEY}" "InstallLocation"
  ${If} $INSTDIR == ""
    SetErrorLevel 13
    Abort
  ${EndIf}
  UserInfo::GetAccountType
  Pop $0
  ${If} $0 != "Admin"
    IfSilent +2
    ExecShellWait "runas" "$INSTDIR\Uninstall.exe"
    Quit
  ${EndIf}
  !insertmacro Init
FunctionEnd

!macro Run COMMAND LABEL
  ClearErrors
  ExecWait '${COMMAND}' $0
  IfErrors ${LABEL}
  StrCmp $0 0 +2
  Goto ${LABEL}
!macroend
!macro SC CMD LABEL
  nsExec::ExecToLog '"$SYSDIR\sc.exe" ${CMD}'
  Pop $0
  StrCmp $0 0 +2
  Goto ${LABEL}
!macroend
!macro Stop LABEL
  ExecWait '"$INSTDIR\app\r2w-desktop.exe" --shutdown-ui'
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "try { $$s = Get-Service -Name R2WDesktop -ErrorAction Stop; if ($$s.Status -ne 1) { $$s.Stop(); $$s.WaitForStatus(1,[TimeSpan]::FromSeconds(15)) } } catch { exit 1 }"'
  Pop $0
  StrCmp $0 0 +2
  Goto ${LABEL}
  Sleep 600
!macroend

; Загруженный SYS может остаться в памяти до перезагрузки. Не планируем
; удаление файла из активного каталога, который может занять новая версия.
!macro Retire Folder
  ${If} ${FileExists} "$INSTDIR\${Folder}\*.*"
    ClearErrors
    GetTempFileName $2 "$INSTDIR"
    ${IfNot} ${Errors}
      Delete "$2"
      ClearErrors
      Rename "$INSTDIR\${Folder}" "$2"
      ${IfNot} ${Errors}
        RMDir /r /REBOOTOK "$2"
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ; Если каталог не удалось переместить, исключаем отложенное удаление по старому имени.
  ; Занятый каталог безопасно остановит следующее переименование.
  RMDir /r "$INSTDIR\${Folder}"
!macroend

Section
  ; При тихой установке повторно проверяем зарегистрированный источник и назначение.
  StrCpy $Relocate 0
  StrCpy $ChangedPath 0
  ${If} $Old != ""
    !insertmacro Run '"$PLUGINSDIR\r2w-folder.exe" check "$Old" "$Old"' badFolder
    ${If} $Old != $INSTDIR
      StrCpy $Relocate 1
    ${EndIf}
  ${EndIf}
  !insertmacro Run '"$PLUGINSDIR\r2w-folder.exe" prepare "$INSTDIR" "$Old"' badFolder
  Goto prepared
  badFolder:
    MessageBox MB_ICONSTOP "Нельзя использовать эту папку для службы R2W. Выберите новый защищённый каталог. Код $0." /SD IDOK
    SetErrorLevel 14
    Abort
  prepared:
  ${If} $Old == ""
    StrCpy $Old $INSTDIR
  ${EndIf}
  StrCpy $HadOld 0
  StrCpy $NewService 0
  StrCpy $StageCode 20
  StrCpy $Failure "Не удалось установить WebView2."
  SetRegView 32
  ReadRegStr $0 HKLM "${WV}" "pv"
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    InitPluginsDir
    SetOutPath "$PLUGINSDIR"
    File "..\build\MicrosoftEdgeWebview2Setup.exe"
    ExecWait '"$PLUGINSDIR\MicrosoftEdgeWebview2Setup.exe" /silent /install' $0
    ReadRegStr $0 HKLM "${WV}" "pv"
    StrCmp $0 "" error
    StrCmp $0 "0.0.0.0" error
  ${EndIf}
  SetRegView 64
  StrCpy $Failure "Проверка файлов R2W не прошла."
  StrCpy $StageCode 30

  SetOutPath "$INSTDIR"
  ; Восстанавливаем прежнюю папку при прерывании между переименованиями.
  IfFileExists "$Old\app\r2w-service.exe" haveApp
  IfFileExists "$Old\previous\r2w-service.exe" 0 haveApp
  Rename "$Old\previous" "$Old\app"
  haveApp:
  !insertmacro Retire stage
  IfFileExists "$INSTDIR\stage\*.*" error
  ClearErrors
  SetOutPath "$INSTDIR\stage"
  File "${BIN}\r2w-service.exe"
  File "${BIN}\r2w-desktop.exe"
  File "..\build\WinDivert.dll"
  File "..\build\WinDivert64.sys"
  File "..\build\WinDivert-LICENSE.txt"
  File "..\LICENSE"
  File "..\THIRD_PARTY_NOTICES.md"
  File "..\docs\public-suffix-list.txt"
  File "..\docs\*.txt"
  File "..\desktop\ui\fonts\OFL-*.txt"
  IfErrors error
  StrCpy $StageCode 31
  !insertmacro Run '"$INSTDIR\stage\r2w-service.exe" --self-test' error
  StrCpy $StageCode 32
  !insertmacro Run '"$INSTDIR\stage\r2w-desktop.exe" --self-test' error
  SetOutPath "$INSTDIR"
  IfFileExists "$Old\app\r2w-service.exe" 0 activate
  StrCpy $HadOld 1
  StrCpy $StageCode 40
  StrCpy $Failure "Не удалось остановить прежнюю версию. Закройте R2W и повторите установку."
  StrCpy $R7 $INSTDIR
  StrCpy $INSTDIR $Old
  !insertmacro Stop stopFailed
  StrCpy $StageCode 41
  !insertmacro Retire previous
  StrCpy $INSTDIR $R7
  ClearErrors
  Rename "$Old\app" "$Old\previous"
  IfErrors resume
  StrCpy $StageCode 42
  IfFileExists "$Old\previous\state.json" 0 activate
  ClearErrors
  CopyFiles /SILENT "$Old\previous\state.json" "$INSTDIR\stage"
  IfErrors restore
  IfFileExists "$INSTDIR\stage\state.json" activate restore
  stopFailed:
  StrCpy $INSTDIR $R7
  Goto error
  activate:
  StrCpy $StageCode 50
  StrCpy $Failure "Служба не прошла проверку запуска. Выполняется откат."
  ClearErrors
  Rename "$INSTDIR\stage" "$INSTDIR\app"
  IfErrors restore
  ${If} $HadOld = 0
    StrCpy $StageCode 60
    !insertmacro SC 'create R2WDesktop binPath= "\"$INSTDIR\app\r2w-service.exe\"" start= auto DisplayName= "R2W Desktop"' rollback
    StrCpy $NewService 1
  ${ElseIf} $Relocate = 1
    !insertmacro SC 'config R2WDesktop binPath= "\"$INSTDIR\app\r2w-service.exe\""' rollback
    StrCpy $ChangedPath 1
  ${EndIf}
  StrCpy $StageCode 61
  !insertmacro SC 'sdset R2WDesktop "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCRP;;;IU)"' rollback
  StrCpy $StageCode 62
  !insertmacro SC 'failure R2WDesktop reset= 86400 actions= restart/5000/restart/15000/restart/60000' rollback
  StrCpy $StageCode 63
  !insertmacro SC 'start R2WDesktop' rollback
  StrCpy $StageCode 80
  !insertmacro Run '"$INSTDIR\app\r2w-service.exe" --health' rollback
  !ifdef R2W_ROLLBACK_TEST
    ; Отдельный тестовый установщик имитирует сбой после запуска новой службы.
    StrCpy $StageCode 81
    Goto rollback
  !endif
  StrCpy $StageCode 90
  ClearErrors
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\R2W Desktop.lnk" "$INSTDIR\app\r2w-desktop.exe"
  WriteRegStr HKLM "${UNKEY}" "DisplayName" "R2W Desktop"
  WriteRegStr HKLM "${UNKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNKEY}" "Publisher" "t0fox"
  WriteRegStr HKLM "${UNKEY}" "DisplayIcon" "$INSTDIR\app\r2w-desktop.exe"
  WriteRegStr HKLM "${UNKEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKLM "${UNKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNKEY}" "NoRepair" 1
  IfErrors rollback
  CreateShortcut "$DESKTOP\R2W Desktop.lnk" "$INSTDIR\app\r2w-desktop.exe"
  ${If} $Relocate = 1
    ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "R2W Desktop"
    ${If} $0 == '"$Old\app\r2w-desktop.exe" --tray'
      WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "R2W Desktop" '"$INSTDIR\app\r2w-desktop.exe" --tray'
    ${EndIf}
    StrCpy $R7 $INSTDIR
    StrCpy $INSTDIR $Old
    !insertmacro Retire previous
    Delete /REBOOTOK "$Old\Uninstall.exe"
    RMDir /REBOOTOK "$Old"
    StrCpy $INSTDIR $R7
  ${Else}
    !insertmacro Retire previous
  ${EndIf}
  Goto done
  rollback:
  ${If} $NewService = 1
  ${OrIf} $HadOld = 1
    !insertmacro Stop error
  ${EndIf}
  ${If} $NewService = 1
    nsExec::ExecToLog '"$SYSDIR\sc.exe" delete R2WDesktop'
    Pop $0
  ${EndIf}
  ClearErrors
  Rename "$INSTDIR\app" "$INSTDIR\stage"
  IfErrors error
  restore:
  ${If} $HadOld = 1
    Rename "$Old\previous" "$Old\app"
    ${If} $ChangedPath == 1
      !insertmacro SC 'config R2WDesktop binPath= "\"$Old\app\r2w-service.exe\""' error
    ${EndIf}
    resume:
    nsExec::ExecToLog '"$SYSDIR\sc.exe" start R2WDesktop'
    Pop $0
  ${EndIf}
  error:
  SetOutPath "$TEMP"
  !insertmacro Retire stage
  MessageBox MB_ICONSTOP "$Failure" /SD IDOK
  SetErrorLevel $StageCode
  Abort
  done:
SectionEnd

Section "Uninstall"

  !insertmacro Stop unFail
  !insertmacro SC 'delete R2WDesktop' unFail
  Delete "$SMPROGRAMS\R2W Desktop.lnk"
  Delete "$DESKTOP\R2W Desktop.lnk"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "R2W Desktop"
  DeleteRegKey HKCU "Software\R2W Desktop"
  DeleteRegKey HKLM "${UNKEY}"
  !insertmacro Retire app
  !insertmacro Retire previous
  !insertmacro Retire stage
  Delete /REBOOTOK "$INSTDIR\Uninstall.exe"
  SetOutPath "$TEMP"
  RMDir /REBOOTOK "$INSTDIR"
  Goto unDone
  unFail:
  MessageBox MB_ICONSTOP "Не удалось остановить или удалить службу R2W." /SD IDOK
  SetErrorLevel 1
  Abort
  unDone:
SectionEnd
