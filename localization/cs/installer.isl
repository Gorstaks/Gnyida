; Gnyida installer messages: Čeština. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Čeština
LanguageID=$0405
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Rotátor hesel (volitelné)
AutoRotateTask=Udržujte heslo tohoto účtu v tajnosti, a to i před vámi. Po spuštění počítače se heslo vymaže, takže se přihlašujete bez něj. Ve chvíli, kdy se přihlásíte, Gnyida jej změní na náhodné heslo a znovu každých 10 minut, když jste přihlášeni, takže prázdné heslo funguje pouze jednou při spuštění a ukradené heslo přestane fungovat během několika minut. Než toto zapnete: hesla uložená ve vašem prohlížeči a ve Windows se mohou ztratit, soubory, které jste zašifrovali pomocí Windows, se mohou stát nečitelnými, po uzamčení obrazovky možná budete muset restartovat počítač, abyste se mohli vrátit, a aplikace nebo naplánované úlohy, které používají toto heslo, přestanou fungovat. Nechte to vypnuté, pokud si nejste jisti.
ScriptKiddieShieldGroup=Blokování skriptů (volitelné)
ScriptKiddieShieldTask=Zapněte Script Kiddie Shield. Blokuje spouštění skriptů všeho druhu: dávkové soubory, PowerShell, VBScript, Python, Node a podobné mimo Windows a Program Files, hostitele skriptů, jako jsou wscript a mshta, a makra Office. Windows Script Host je vypnuto, PowerShell spouští podepsané skripty pouze v Constrained Language Mode a soubory skriptů se místo spuštění otevírají v prohlížeči pouze pro čtení. To je záměrně přísné a narušuje skripty a vývojářské nástroje, které se spouštějí mimo Program Files.
ScriptKiddieShieldAuditTask=Pouze protokolovat: zaznamenejte, co by bylo zablokováno, aniž byste to zastavili (zásady se stále používají). Pokud si nejste jisti, použijte nejprve několik dní.
ScriptKiddieShieldNotEnabled=Aplikace Gnyida je nainstalována, ale aplikaci Script Kiddie Shield nelze zapnout (kód ukončení %1). Podrobnosti jsou v %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Aplikaci Script Kiddie Shield se nepodařilo odebrat, proto byla odinstalace zrušena. Jeho skriptovací politika by jinak zůstala na svém místě bez programu, který ji spravuje.
StatusStarting=Spouštění Gnyida...
ExploitShieldStartFailed=Instalačnímu programu se nepodařilo zapnout automatickou ochranu proti zneužití.
ExploitShieldScheduleFailed=Instalační program nemohl naplánovat automatickou ochranu proti zneužití. Podrobnosti jsou v protokolu auditu ExploitShield.
AutoRotateNotEnabled=Aplikace Gnyida je nainstalována, ale rotátor hesel nelze zapnout.%n%nPodrobnosti: %1
DotNetRequired=Gnyida potřebuje .NET Framework 4.8.%n%nAno: otevřete stránku stahování společnosti Microsoft%nNe: zrušit nastavení
DotNetRunAgain=Po instalaci .NET Framework 4.8 spusťte znovu nastavení Gnyida.
UpgradeStopFailed=Aplikaci Gnyida nebylo možné zastavit kvůli upgradu. Restartujte počítač a znovu spusťte instalaci. Pokud to nepomůže, nahlaste problém a přiložte protokol nastavení.
UpgradeExploitShieldStopFailed=Instalačnímu programu se nepodařilo zastavit automatickou ochranu proti zneužití před upgradem.
UpgradeExploitShieldScheduleFailed=Instalačnímu programu se nepodařilo odstranit starý plán ochrany proti zneužití před upgradem.
InstallDirNotProtected=Gnyida musí být nainstalován pod Program Files, protože běží s plnými systémovými právy z instalační složky. Aktuálně je nainstalován v prostředí %1, které není chráněno. Odinstalujte jej a poté znovu spusťte instalaci.
UninstallExploitShieldStopFailed=Aplikaci Gnyida ExploitShield nelze zastavit, proto byla odinstalace zrušena.
UninstallExploitShieldScheduleFailed=Plán Gnyida ExploitShield se nepodařilo odstranit, proto bylo odinstalování zrušeno.
AutoRotateUninstallBlankFailed=Odinstalace byla zastavena, abyste nebyli uzamčeni. Gnyida nemohl vymazat heslo tohoto účtu a odstranění rotátoru hesel nyní může ponechat účet s heslem, které nikdo nezná.%n%nPodrobnosti: %1%n%nOpravte problém a poté znovu odinstalujte.
AutoRotateUninstallExeMissing=Odinstalace byla zastavena, abyste nebyli uzamčeni. Rotátor hesel je stále naplánován, ale jeho programový soubor chybí, takže Gnyida nemůže vymazat heslo tohoto účtu. Znovu nainstalujte aplikaci Gnyida a poté ji odinstalujte.
