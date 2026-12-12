Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!include "FileFunc.nsh"
!define APP "R2O Desktop"
!define SCM "R2ODesktop"
!define UNKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\R2ODesktop"
!define WV "SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
!define BIN "..\target\x86_64-pc-windows-msvc\release"
!define MUI_ICON "..\desktop\icons\icon.ico"
!define MUI_UNICON "..\desktop\icons\icon.ico"
Name "${APP}"
!ifdef R2W_ROLLBACK_TEST
OutFile "..\build\failed-update.exe"
!else
OutFile "..\dist\R2O-Desktop-x64.exe"
!endif
InstallDir "$PROGRAMFILES64\R2O Desktop"
RequestExecutionLevel admin
ManifestDPIAware true
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show
BrandingText "R2O Desktop 0.1.0"
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Russian"
Var HadOld
Var NewService
Var Failure
Var StageCode
Var Mutex

!macro Init
  SetRegView 64
  SetShellVarContext all
  StrCpy $INSTDIR "$PROGRAMFILES64\R2O Desktop"
  System::Call 'kernel32::CreateMutexW(p0,i0,w "Global\R2ODesktopSetup")p.r0 ?e'
  Pop $1
  StrCpy $Mutex $0
  ${If} $1 = 183
  ${OrIf} $0 = 0
    SetErrorLevel 12
    Abort
  ${EndIf}
!macroend
Function .onInit
  !insertmacro Init
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Нужна Windows x64." /SD IDOK
    Abort
  ${EndIf}
FunctionEnd
Function un.onInit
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
  ExecWait '"$INSTDIR\app\r2o-desktop.exe" --shutdown-ui'
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "try { $$s = Get-Service -Name R2ODesktop -ErrorAction Stop; if ($$s.Status -ne 1) { $$s.Stop(); $$s.WaitForStatus(1,[TimeSpan]::FromSeconds(15)) } } catch { exit 1 }"'
  Pop $0
  StrCmp $0 0 +2
  Goto ${LABEL}
  Sleep 600
!macroend

; A loaded SYS may stay mapped until reboot. Never register a delayed
; deletion against an active slot that a later setup may reuse.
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
  ; If moving the folder was impossible, do not schedule deletes against
  ; the reusable name. An occupied slot makes the next rename fail safely.
  RMDir /r "$INSTDIR\${Folder}"
!macroend

Section
  ; Prevent /D= from redirecting a privileged service into a writable folder.
  StrCpy $INSTDIR "$PROGRAMFILES64\R2O Desktop"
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
  StrCpy $Failure "Проверка файлов R2O не прошла."
  StrCpy $StageCode 30
  CreateDirectory "$INSTDIR"
  SetOutPath "$INSTDIR"
  ; Recover the previous directory after an interruption between renames.
  IfFileExists "$INSTDIR\app\r2o-service.exe" haveApp
  IfFileExists "$INSTDIR\previous\r2o-service.exe" 0 haveApp
  Rename "$INSTDIR\previous" "$INSTDIR\app"
  haveApp:
  !insertmacro Retire stage
  IfFileExists "$INSTDIR\stage\*.*" error
  ClearErrors
  SetOutPath "$INSTDIR\stage"
  File "${BIN}\r2o-service.exe"
  File "${BIN}\r2o-desktop.exe"
  File "..\build\WinDivert.dll"
  File "..\build\WinDivert64.sys"
  File "..\build\WinDivert-LICENSE.txt"
  File "..\LICENSE"
  File "..\THIRD_PARTY_NOTICES.md"
  File "..\docs\*.txt"
  File "..\desktop\ui\fonts\OFL-*.txt"
  IfErrors error
  StrCpy $StageCode 31
  !insertmacro Run '"$INSTDIR\stage\r2o-service.exe" --self-test' error
  StrCpy $StageCode 32
  !insertmacro Run '"$INSTDIR\stage\r2o-desktop.exe" --self-test' error
  SetOutPath "$INSTDIR"
  IfFileExists "$INSTDIR\app\r2o-service.exe" 0 activate
  StrCpy $HadOld 1
  StrCpy $StageCode 40
  StrCpy $Failure "Не удалось остановить прежнюю версию. Закройте R2O и повторите установку."
  !insertmacro Stop error
  StrCpy $StageCode 41
  !insertmacro Retire previous
  ClearErrors
  Rename "$INSTDIR\app" "$INSTDIR\previous"
  IfErrors resume
  StrCpy $StageCode 42
  IfFileExists "$INSTDIR\previous\state.json" 0 activate
  ClearErrors
  CopyFiles /SILENT "$INSTDIR\previous\state.json" "$INSTDIR\stage"
  IfErrors restore
  IfFileExists "$INSTDIR\stage\state.json" 0 restore
  activate:
  StrCpy $StageCode 50
  StrCpy $Failure "Служба не прошла проверку запуска. Выполняется откат."
  ClearErrors
  Rename "$INSTDIR\stage" "$INSTDIR\app"
  IfErrors restore
  ${If} $HadOld = 0
    StrCpy $StageCode 60
    !insertmacro SC 'create R2ODesktop binPath= "\"$INSTDIR\app\r2o-service.exe\"" start= auto DisplayName= "R2O Desktop"' rollback
    StrCpy $NewService 1
  ${EndIf}
  StrCpy $StageCode 61
  !insertmacro SC 'sdset R2ODesktop "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCRP;;;IU)"' rollback
  StrCpy $StageCode 62
  !insertmacro SC 'failure R2ODesktop reset= 86400 actions= restart/5000/restart/15000/restart/60000' rollback
  StrCpy $StageCode 63
  !insertmacro SC 'start R2ODesktop' rollback
  StrCpy $StageCode 80
  !insertmacro Run '"$INSTDIR\app\r2o-service.exe" --health' rollback
  !ifdef R2W_ROLLBACK_TEST
    ; A separate test-only installer fails after the replacement service starts.
    StrCpy $StageCode 81
    Goto rollback
  !endif
  StrCpy $StageCode 90
  ClearErrors
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\R2O Desktop.lnk" "$INSTDIR\app\r2o-desktop.exe"
  WriteRegStr HKLM "${UNKEY}" "DisplayName" "R2O Desktop"
  WriteRegStr HKLM "${UNKEY}" "DisplayVersion" "0.1.0"
  WriteRegStr HKLM "${UNKEY}" "Publisher" "t0fox"
  WriteRegStr HKLM "${UNKEY}" "DisplayIcon" "$INSTDIR\app\r2o-desktop.exe"
  WriteRegStr HKLM "${UNKEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKLM "${UNKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNKEY}" "NoRepair" 1
  IfErrors rollback
  !insertmacro Retire previous
  IfSilent done
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\app\r2o-desktop.exe"'
  Goto done
  rollback:
  ${If} $NewService = 1
  ${OrIf} $HadOld = 1
    !insertmacro Stop error
  ${EndIf}
  ${If} $NewService = 1
    nsExec::ExecToLog '"$SYSDIR\sc.exe" delete R2ODesktop'
    Pop $0
  ${EndIf}
  ClearErrors
  Rename "$INSTDIR\app" "$INSTDIR\stage"
  IfErrors error
  restore:
  ${If} $HadOld = 1
    Rename "$INSTDIR\previous" "$INSTDIR\app"
    resume:
    nsExec::ExecToLog '"$SYSDIR\sc.exe" start R2ODesktop'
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
  StrCpy $INSTDIR "$PROGRAMFILES64\R2O Desktop"
  !insertmacro Stop unFail
  !insertmacro SC 'delete R2ODesktop' unFail
  Delete "$SMPROGRAMS\R2O Desktop.lnk"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "R2O Desktop"
  DeleteRegKey HKCU "Software\R2O Desktop"
  DeleteRegKey HKLM "${UNKEY}"
  !insertmacro Retire app
  !insertmacro Retire previous
  !insertmacro Retire stage
  Delete /REBOOTOK "$INSTDIR\Uninstall.exe"
  SetOutPath "$TEMP"
  RMDir /REBOOTOK "$INSTDIR"
  Goto unDone
  unFail:
  MessageBox MB_ICONSTOP "Не удалось остановить или удалить службу R2O." /SD IDOK
  SetErrorLevel 1
  Abort
  unDone:
SectionEnd
