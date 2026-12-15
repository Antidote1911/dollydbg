; Installateur Windows de DollyDbg (NSIS 3).
; (makensis travaille depuis le dossier de ce script : chemins relatifs à resources/windows ; SRCDIR et FILELIST absolus.)
; Installation pour l'utilisateur seul, dans %LOCALAPPDATA%\Programs\DollyDbg : aucune élévation, donc les mises à
; jour lancées par DollyDbg (setup.exe /S /UPDATE) se font sans invite UAC.
;
; filelist.sh <dossier DollyDbg du zip> files.nsh
; makensis -DVERSION=0.5.11 -DSRCDIR=<dossier DollyDbg du zip> -DFILELIST=files.nsh -DOUTFILE=<setup.exe> dollydbg.nsi

!ifndef VERSION | SRCDIR | OUTFILE | FILELIST
  !error "Définir VERSION, SRCDIR, FILELIST et OUTFILE (-DVERSION=… -DSRCDIR=… -DFILELIST=… -DOUTFILE=…)"
!endif
!include "${FILELIST}"

Unicode true
SetCompressor /SOLID lzma
RequestExecutionLevel user
ManifestDPIAware true

!define APP "DollyDbg"
!define EXE "dollydbg.exe"
!define REGKEY "Software\${APP}"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP}"

Name "${APP} ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\${APP}"
; Mise à jour : même dossier que l'installation précédente.
InstallDirRegKey HKCU "${REGKEY}" "InstallDir"
BrandingText "${APP} ${VERSION}"

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=0 "ProductName" "${APP}"
VIAddVersionKey /LANG=0 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=0 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=0 "FileDescription" "${APP} Setup"
VIAddVersionKey /LANG=0 "LegalCopyright" "GPL-3.0-or-later"

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"

!define MUI_ICON "./../icons/dollydbg.ico"
!define MUI_UNICON "./../icons/dollydbg.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\${EXE}"

!insertmacro MUI_PAGE_LICENSE "./../../LICENSE"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
; Français si Windows est en français, anglais sinon.
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "French"

LangString WaitClose ${LANG_ENGLISH} "DollyDbg is still running. Close it, then click Retry."
LangString WaitClose ${LANG_FRENCH} "DollyDbg est encore ouvert. Fermez-le, puis cliquez sur Réessayer."
LangString SecApp ${LANG_ENGLISH} "DollyDbg (required)"
LangString SecApp ${LANG_FRENCH} "DollyDbg (obligatoire)"
LangString SecStart ${LANG_ENGLISH} "Start menu entry"
LangString SecStart ${LANG_FRENCH} "Entrée dans le menu Démarrer"
LangString SecDesktop ${LANG_ENGLISH} "Desktop shortcut"
LangString SecDesktop ${LANG_FRENCH} "Raccourci sur le bureau"
LangString DescApp ${LANG_ENGLISH} "The debugger and its files."
LangString DescApp ${LANG_FRENCH} "Le débogueur et ses fichiers."
LangString DescStart ${LANG_ENGLISH} "Adds DollyDbg to the Start menu."
LangString DescStart ${LANG_FRENCH} "Ajoute DollyDbg au menu Démarrer."
LangString DescDesktop ${LANG_ENGLISH} "Puts a DollyDbg shortcut on the desktop."
LangString DescDesktop ${LANG_FRENCH} "Place un raccourci vers DollyDbg sur le bureau."

Var Update


; Attend que dollydbg.exe ne soit plus utilisé (fichier ouvrable en écriture) : 60 s au plus en mode
; silencieux (mise à jour lancée par DollyDbg, qui se ferme), puis demande à l'utilisateur.
Function WaitForExit
  IfFileExists "$INSTDIR\${EXE}" 0 done
  StrCpy $1 0
  loop:
    ClearErrors
    FileOpen $0 "$INSTDIR\${EXE}" a
    ${IfNot} ${Errors}
      FileClose $0
      Goto done
    ${EndIf}
    IntOp $1 $1 + 1
    ${If} $1 < 120
      Sleep 500
      Goto loop
    ${EndIf}
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "$(WaitClose)" /SD IDCANCEL IDRETRY retry
    Abort
  retry:
    StrCpy $1 0
    Goto loop
  done:
FunctionEnd

Section "$(SecApp)" SecMain
  SectionIn RO
  SetShellVarContext current
  Call WaitForExit
  ; Version précédente : ses DLL (leurs noms changent avec Qt) et les fichiers que celle-ci installe.
  Delete "$INSTDIR\*.dll"
  Delete "$INSTDIR\*.dollydbg-old*"
  !insertmacro RemoveInstalledFiles

  SetOutPath "$INSTDIR"
  ; makensis de Windows veut « \ » après un chemin Windows, celui de Linux « / ».
  !ifdef NSIS_WIN32_MAKENSIS
    File /r "${SRCDIR}\*.*"
  !else
    File /r "${SRCDIR}/*.*"
  !endif
  WriteUninstaller "$INSTDIR\uninstall.exe"
  ; Raccourcis : refaits par leurs sections, s'ils sont choisis.
  Delete "$SMPROGRAMS\${APP}.lnk"
  Delete "$DESKTOP\${APP}.lnk"

  WriteRegStr HKCU "${REGKEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayName" "${APP}"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTKEY}" "Publisher" "Antidote1911"
  WriteRegStr HKCU "${UNINSTKEY}" "URLInfoAbout" "https://github.com/Antidote1911/dollydbg"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\${EXE}"
  WriteRegStr HKCU "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${UNINSTKEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "${UNINSTKEY}" "EstimatedSize" "$0"

SectionEnd

Section "$(SecStart)" SecStartMenu
  SetShellVarContext current
  CreateShortcut "$SMPROGRAMS\${APP}.lnk" "$INSTDIR\${EXE}"
SectionEnd

Section "$(SecDesktop)" SecDesktopIcon
  SetShellVarContext current
  CreateShortcut "$DESKTOP\${APP}.lnk" "$INSTDIR\${EXE}"
SectionEnd

; Dernière section : retient les choix, puis relance DollyDbg après une mise à jour lancée par lui.
Section "-Finish"
  ${If} ${SectionIsSelected} ${SecStartMenu}
    WriteRegDWORD HKCU "${REGKEY}" "StartMenu" 1
  ${Else}
    WriteRegDWORD HKCU "${REGKEY}" "StartMenu" 0
  ${EndIf}
  ${If} ${SectionIsSelected} ${SecDesktopIcon}
    WriteRegDWORD HKCU "${REGKEY}" "Desktop" 1
  ${Else}
    WriteRegDWORD HKCU "${REGKEY}" "Desktop" 0
  ${EndIf}
  ${If} $Update == 1
    Exec '"$INSTDIR\${EXE}"'
  ${EndIf}
SectionEnd

; Après les sections : .onInit lit leurs numéros (SecStartMenu, SecDesktopIcon).
Function .onInit
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/UPDATE" $1
  ${IfNot} ${Errors}
    StrCpy $Update 1
  ${EndIf}
  ; Raccourcis : les choix de l'installation précédente (une mise à jour silencieuse les garde).
  ClearErrors
  ReadRegDWORD $0 HKCU "${REGKEY}" "StartMenu"
  ${IfNot} ${Errors}
  ${AndIf} $0 == 0
    SectionSetFlags ${SecStartMenu} 0
  ${EndIf}
  ClearErrors
  ReadRegDWORD $0 HKCU "${REGKEY}" "Desktop"
  ${IfNot} ${Errors}
  ${AndIf} $0 == 0
    SectionSetFlags ${SecDesktopIcon} 0
  ${EndIf}
FunctionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} $(DescApp)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecStartMenu} $(DescStart)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktopIcon} $(DescDesktop)
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  SetShellVarContext current
  Call un.WaitForExit
  Delete "$SMPROGRAMS\${APP}.lnk"
  Delete "$DESKTOP\${APP}.lnk"
  ; Seulement ce que l'installateur a mis : le dossier n'est supprimé que s'il est vide ensuite.
  !insertmacro RemoveInstalledFiles
  Delete "$INSTDIR\*.dollydbg-old*"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "${UNINSTKEY}"
  DeleteRegKey HKCU "${REGKEY}"
SectionEnd

Function un.WaitForExit
  IfFileExists "$INSTDIR\${EXE}" 0 done
  loop:
    ClearErrors
    FileOpen $0 "$INSTDIR\${EXE}" a
    ${IfNot} ${Errors}
      FileClose $0
      Goto done
    ${EndIf}
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "$(WaitClose)" /SD IDCANCEL IDRETRY loop
    Abort
  done:
FunctionEnd
