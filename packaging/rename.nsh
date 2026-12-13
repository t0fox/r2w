; После выхода процесса Windows иногда ещё удерживает каталог. Сначала
; пробуем сразу, затем ждём до двух секунд. Чужое назначение не удаляем.
Var RenameRetries
!macro RenameFolder SOURCE TARGET FAILURE
  StrCpy $RenameRetries 20
  ${Do}
    ClearErrors
    Rename "${SOURCE}" "${TARGET}"
    ${IfNot} ${Errors}
      ${ExitDo}
    ${EndIf}
    ${If} $RenameRetries == 0
      Goto ${FAILURE}
    ${EndIf}
    IntOp $RenameRetries $RenameRetries - 1
    Sleep 100
  ${Loop}
!macroend
