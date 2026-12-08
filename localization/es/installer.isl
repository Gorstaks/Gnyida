; Gnyida installer messages: Español. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Español
LanguageID=$0c0a
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Rotador de contraseñas (opcional)
AutoRotateTask=Mantenga la contraseña de esta cuenta en secreto, incluso para usted. Cuando se inicia la PC, la contraseña se borra, por lo que inicia sesión sin una. En el momento en que inicia sesión, Gnyida la cambia a una contraseña aleatoria y nuevamente cada 10 minutos mientras inicia sesión, de modo que la contraseña vacía solo funciona una vez por inicio y una contraseña robada deja de funcionar en cuestión de minutos. Antes de activar esto: las contraseñas guardadas en su navegador y en Windows pueden perderse, los archivos que cifró con Windows pueden volverse ilegibles, después de bloquear la pantalla es posible que necesite reiniciar la PC para volver a ingresar, y las aplicaciones o tareas programadas que usan esta contraseña dejarán de funcionar. Déjalo así a menos que estés seguro.
ScriptKiddieShieldGroup=Bloqueo de scripts (opcional)
ScriptKiddieShieldTask=Enciende Script Kiddie Shield. Bloquea la ejecución de scripts de todo tipo: archivos por lotes, PowerShell, VBScript, Python, Node y similares fuera de Windows y Program Files, hosts de scripts como wscript y mshta, y macros de Office. Windows Script Host está desactivado, PowerShell ejecuta scripts firmados solo en Constrained Language Mode y los archivos de script se abren en un visor de solo lectura en lugar de ejecutarse. Esto es deliberadamente estricto e interrumpe los scripts y las herramientas de desarrollo que se ejecutan desde fuera de Program Files.
ScriptKiddieShieldAuditTask=Solo registrar: registra lo que se bloquearía sin detenerlo (la política aún se aplica). Utilice esto durante unos días primero si no está seguro.
ScriptKiddieShieldNotEnabled=Gnyida está instalado, pero Script Kiddie Shield no se pudo activar (código de salida %1). Los detalles están en %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Script Kiddie Shield no se pudo eliminar, por lo que se canceló la desinstalación. De lo contrario, su política de scripts permanecería vigente sin el programa que la gestiona.
StatusStarting=Comenzando Gnyida....
ExploitShieldStartFailed=El programa de instalación no pudo activar la protección automática contra exploits.
ExploitShieldScheduleFailed=El programa de instalación no pudo programar la protección automática contra exploits. Los detalles se encuentran en el registro de auditoría ExploitShield.
AutoRotateNotEnabled=Gnyida está instalado, pero no se pudo activar el rotador de contraseñas.%n%nDetalles: %1
DotNetRequired=Gnyida necesita .NET Framework 4.8.%n%nSí: abra la página de descarga de Microsoft%nNo: cancelar la configuración
DotNetRunAgain=Después de instalar .NET Framework 4.8, ejecute la instalación de Gnyida nuevamente.
UpgradeStopFailed=No se pudo detener Gnyida para la actualización. Reinicie la PC y ejecute la configuración nuevamente. Si eso no ayuda, informe el problema e incluya el registro de configuración.
UpgradeExploitShieldStopFailed=El programa de instalación no pudo detener la protección automática contra exploits antes de la actualización.
UpgradeExploitShieldScheduleFailed=El programa de instalación no pudo eliminar el antiguo programa de protección contra exploits antes de la actualización.
InstallDirNotProtected=Gnyida debe instalarse en Program Files, porque se ejecuta con todos los derechos del sistema desde su carpeta de instalación. Actualmente está instalado en %1, que no está protegido. Desinstálelo y luego ejecute la instalación nuevamente.
UninstallExploitShieldStopFailed=Gnyida ExploitShield no se pudo detener, por lo que se canceló la desinstalación.
UninstallExploitShieldScheduleFailed=La programación Gnyida ExploitShield no se pudo eliminar, por lo que se canceló la desinstalación.
AutoRotateUninstallBlankFailed=La desinstalación se detuvo para que no quedes bloqueado. Gnyida no pudo borrar la contraseña de esta cuenta y eliminar el rotador de contraseñas ahora podría dejar la cuenta con una contraseña que nadie conoce.%n%nDetalles: %1%n%nSolucione el problema y luego desinstálelo nuevamente.
AutoRotateUninstallExeMissing=La desinstalación se detuvo para que no quedes bloqueado. El rotador de contraseñas todavía está programado, pero falta su archivo de programa, por lo que Gnyida no puede borrar la contraseña de esta cuenta. Instale Gnyida nuevamente y luego desinstálelo.
