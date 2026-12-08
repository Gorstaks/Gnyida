; Gnyida installer messages: Deutsch. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Deutsch
LanguageID=$0407
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Passwort-Rotator (optional)
AutoRotateTask=Halten Sie das Passwort dieses Kontos auch vor Ihnen geheim. Beim Starten des PCs wird das Passwort gelöscht, sodass Sie sich ohne Passwort anmelden können. Sobald Sie sich anmelden, ändert Gnyida es in ein zufälliges Passwort und erneut alle 10 Minuten, während Sie angemeldet sind, sodass das leere Passwort nur einmal pro Start funktioniert und ein gestohlenes Passwort innerhalb von Minuten nicht mehr funktioniert. Bevor Sie dies aktivieren: In Ihrem Browser und in Windows gespeicherte Passwörter können verloren gehen, mit Windows verschlüsselte Dateien können unlesbar werden, nach dem Sperren des Bildschirms müssen Sie möglicherweise den PC neu starten, um wieder darauf zugreifen zu können, und Apps oder geplante Aufgaben, die dieses Passwort verwenden, funktionieren nicht mehr. Lassen Sie dies weg, es sei denn, Sie sind sich sicher.
ScriptKiddieShieldGroup=Skriptblockierung (optional)
ScriptKiddieShieldTask=Schalten Sie Script Kiddie Shield ein. Es blockiert die Ausführung von Skripten jeglicher Art: Batchdateien, PowerShell, VBScript, Python, Node und ähnliches außerhalb von Windows und Program Files, Skripthosts wie wscript und mshta sowie Office-Makros. Windows Script Host ist deaktiviert, PowerShell führt signierte Skripte nur in Constrained Language Mode aus und Skriptdateien werden in einem schreibgeschützten Viewer geöffnet, anstatt ausgeführt zu werden. Dies ist bewusst streng und macht Skripte und Entwicklertools kaputt, die von außerhalb Program Files ausgeführt werden.
ScriptKiddieShieldAuditTask=Nur protokollieren: Zeichnen Sie auf, was blockiert würde, ohne es zu stoppen (die Richtlinie wird weiterhin angewendet). Wenn Sie sich nicht sicher sind, verwenden Sie dies zunächst einige Tage lang.
ScriptKiddieShieldNotEnabled=Gnyida ist installiert, aber Script Kiddie Shield konnte nicht aktiviert werden (Exit-Code %1). Details finden Sie in %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Script Kiddie Shield konnte nicht entfernt werden, daher wurde die Deinstallation abgebrochen. Die Skriptrichtlinie würde andernfalls ohne das Programm, das sie verwaltet, bestehen bleiben.
StatusStarting=Startet Gnyida...
ExploitShieldStartFailed=Setup konnte den automatischen Exploit-Schutz nicht aktivieren.
ExploitShieldScheduleFailed=Das Setup konnte den automatischen Exploit-Schutz nicht planen. Details finden Sie im Audit-Protokoll ExploitShield.
AutoRotateNotEnabled=Gnyida ist installiert, aber der Passwort-Rotator konnte nicht aktiviert werden.%n%nDetails: %1
DotNetRequired=Gnyida benötigt .NET Framework 4.8.%n%nJa: Öffnen Sie die Download-Seite von Microsoft%nNein: Einrichtung abbrechen
DotNetRunAgain=Führen Sie nach der Installation von .NET Framework 4.8 das Gnyida-Setup erneut aus.
UpgradeStopFailed=Gnyida konnte für das Upgrade nicht gestoppt werden. Starten Sie den PC neu und führen Sie das Setup erneut aus. Wenn das nicht hilft, melden Sie bitte das Problem und fügen Sie das Setup-Protokoll bei.
UpgradeExploitShieldStopFailed=Das Setup konnte den automatischen Exploit-Schutz vor dem Upgrade nicht stoppen.
UpgradeExploitShieldScheduleFailed=Das Setup konnte den alten Exploit-Schutzplan vor dem Upgrade nicht entfernen.
InstallDirNotProtected=Gnyida muss unter Program Files installiert werden, da es mit vollständigen Systemrechten aus seinem Installationsordner ausgeführt wird. Es ist derzeit in %1 installiert, das nicht geschützt ist. Deinstallieren Sie es und führen Sie dann das Setup erneut aus.
UninstallExploitShieldStopFailed=Gnyida ExploitShield konnte nicht gestoppt werden, daher wurde die Deinstallation abgebrochen.
UninstallExploitShieldScheduleFailed=Der Gnyida ExploitShield-Zeitplan konnte nicht entfernt werden, daher wurde die Deinstallation abgebrochen.
AutoRotateUninstallBlankFailed=Die Deinstallation wurde gestoppt, damit Sie nicht ausgesperrt werden. Gnyida konnte das Passwort dieses Kontos nicht löschen und das Entfernen des Passwort-Rotators könnte dazu führen, dass das Konto mit einem Passwort zurückbleibt, das niemand kennt.%n%nDetails: %1%n%nBeheben Sie das Problem und deinstallieren Sie es erneut.
AutoRotateUninstallExeMissing=Die Deinstallation wurde gestoppt, damit Sie nicht ausgesperrt werden. Der Passwort-Rotator ist noch geplant, aber seine Programmdatei fehlt, sodass Gnyida das Passwort dieses Kontos nicht löschen kann. Installieren Sie Gnyida erneut und deinstallieren Sie es anschließend.
