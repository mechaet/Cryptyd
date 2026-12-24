!define APPNAME "CertPilot"
!define VERSION "1.0.0"
!define PUBLISHER "CertPilot"
!define EXENAME "certpilot.exe"
!define GUIEXE "certpilot-gui.exe"

Name "${APPNAME}"
OutFile "CertPilotSetup.exe"
InstallDir "$PROGRAMFILES64\CertPilot"
RequestExecutionLevel admin
Unicode true
SetCompressor /SOLID lzma

Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Section "Install"
  SetOutPath "$INSTDIR"
  File "..\dist\windows\certpilot.exe"
  File "..\dist\windows\certpilot-gui.exe"
  File "..\README.md"
  File "..\LETSENCRYPT_COMPLIANCE.md"

  CreateDirectory "$SMPROGRAMS\CertPilot"
  CreateShortCut "$SMPROGRAMS\CertPilot\CertPilot.lnk" "$INSTDIR\${GUIEXE}"
  CreateShortCut "$SMPROGRAMS\CertPilot\Uninstall.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortCut "$DESKTOP\CertPilot.lnk" "$INSTDIR\${GUIEXE}"

  nsExec::ExecToLog '"$INSTDIR\${EXENAME}" install'
  nsExec::ExecToLog '"$INSTDIR\${EXENAME}" start'

  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\CertPilot" "DisplayName" "${APPNAME}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\CertPilot" "UninstallString" "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\CertPilot" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\CertPilot" "Publisher" "${PUBLISHER}"
SectionEnd

Section "Uninstall"
  nsExec::ExecToLog '"$INSTDIR\${EXENAME}" stop'
  nsExec::ExecToLog '"$INSTDIR\${EXENAME}" uninstall'
  Delete "$INSTDIR\${EXENAME}"
  Delete "$INSTDIR\${GUIEXE}"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\LETSENCRYPT_COMPLIANCE.md"
  Delete "$INSTDIR\Uninstall.exe"
  Delete "$SMPROGRAMS\CertPilot\CertPilot.lnk"
  Delete "$SMPROGRAMS\CertPilot\Uninstall.lnk"
  RMDir "$SMPROGRAMS\CertPilot"
  Delete "$DESKTOP\CertPilot.lnk"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\CertPilot"
  RMDir "$INSTDIR"
SectionEnd
