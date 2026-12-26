!define APPNAME "Cryptyd"
!define VERSION "0.8.3"
!define PUBLISHER "Cryptyd"
!define EXENAME "cryptyd.exe"
!define GUIEXE "cryptyd-gui.exe"

Name "${APPNAME}"
OutFile "CryptydSetup.exe"
InstallDir "$PROGRAMFILES64\Cryptyd"
RequestExecutionLevel admin
Unicode true
SetCompressor /SOLID lzma
Icon "..\assets\cryptyd.ico"
UninstallIcon "..\assets\cryptyd.ico"

Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Section "Install"
  nsExec::ExecToLog '"$INSTDIR\${EXENAME}" stop'
  SetOutPath "$INSTDIR"
  File "..\dist\windows\cryptyd.exe"
  File "..\dist\windows\cryptyd-gui.exe"
  File "..\assets\cryptyd.ico"
  File "..\README.md"
  File "..\LETSENCRYPT_COMPLIANCE.md"

  CreateDirectory "$SMPROGRAMS\Cryptyd"
  CreateShortCut "$SMPROGRAMS\Cryptyd\Cryptyd.lnk" "$INSTDIR\${GUIEXE}" "" "$INSTDIR\cryptyd.ico"
  CreateShortCut "$SMPROGRAMS\Cryptyd\Uninstall.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\cryptyd.ico"
  CreateShortCut "$DESKTOP\Cryptyd.lnk" "$INSTDIR\${GUIEXE}" "" "$INSTDIR\cryptyd.ico"

  nsExec::ExecToLog '"$INSTDIR\${EXENAME}" install'
  nsExec::ExecToLog '"$INSTDIR\${EXENAME}" start'

  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Cryptyd" "DisplayName" "${APPNAME}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Cryptyd" "UninstallString" "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Cryptyd" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Cryptyd" "Publisher" "${PUBLISHER}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Cryptyd" "DisplayIcon" "$INSTDIR\cryptyd.ico"
SectionEnd

Section "Uninstall"
  nsExec::ExecToLog '"$INSTDIR\${EXENAME}" stop'
  nsExec::ExecToLog '"$INSTDIR\${EXENAME}" uninstall'
  Delete "$INSTDIR\${EXENAME}"
  Delete "$INSTDIR\${GUIEXE}"
  Delete "$INSTDIR\cryptyd.ico"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\LETSENCRYPT_COMPLIANCE.md"
  Delete "$INSTDIR\Uninstall.exe"
  Delete "$SMPROGRAMS\Cryptyd\Cryptyd.lnk"
  Delete "$SMPROGRAMS\Cryptyd\Uninstall.lnk"
  RMDir "$SMPROGRAMS\Cryptyd"
  Delete "$DESKTOP\Cryptyd.lnk"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Cryptyd"
  RMDir "$INSTDIR"
SectionEnd
