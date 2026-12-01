; Ganchos del instalador NSIS de NETLoom.
;
; WireGuard para Windows viaja dentro del instalador (MSI oficial firmado por
; WireGuard LLC, verificado al empaquetar). Se instala en silencio y solo si
; todavía no está, sin abrir su propia ventana. Al desinstalar NETLoom no se
; quita, porque otras herramientas del equipo pueden usarlo.

!macro NSIS_HOOK_POSTINSTALL
  ${IfNot} ${FileExists} "$PROGRAMFILES64\WireGuard\wireguard.exe"
    DetailPrint "Instalando WireGuard para Windows..."
    ExecWait '"$SYSDIR\msiexec.exe" /i "$INSTDIR\wireguard-amd64.msi" /qn /norestart DO_NOT_LAUNCH=1' $0
    ${If} $0 != 0
    ${AndIf} $0 != 3010
      MessageBox MB_ICONEXCLAMATION|MB_OK "No se pudo instalar WireGuard (código $0).$\r$\nNETLoom no va a poder conectar hasta que esté instalado."
    ${EndIf}
  ${Else}
    DetailPrint "WireGuard ya está instalado."
  ${EndIf}
  ; El MSI ya no hace falta en la carpeta de la aplicación.
  Delete "$INSTDIR\wireguard-amd64.msi"
!macroend
