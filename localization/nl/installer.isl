; Gnyida installer messages: Nederlands. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Nederlands
LanguageID=$0413
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Wachtwoordrotator (optioneel)
AutoRotateTask=Houd het wachtwoord van dit account geheim, zelfs voor u. Wanneer de pc opstart, wordt het wachtwoord gewist, zodat u zich zonder wachtwoord kunt aanmelden. Op het moment dat u zich aanmeldt, verandert Gnyida dit in een willekeurig wachtwoord, en opnieuw elke 10 minuten terwijl u bent aangemeld. Het lege wachtwoord werkt dus slechts één keer per keer en een gestolen wachtwoord werkt binnen enkele minuten niet meer. Voordat u dit inschakelt: wachtwoorden die in uw browser en in Windows zijn opgeslagen, kunnen verloren gaan, bestanden die u met Windows hebt gecodeerd, kunnen onleesbaar worden. Nadat u het scherm hebt vergrendeld, moet u mogelijk de pc opnieuw opstarten om weer toegang te krijgen, en apps of geplande taken die dit wachtwoord gebruiken, werken niet meer. Laat dit uit tenzij u het zeker weet.
ScriptKiddieShieldGroup=Scriptblokkering (optioneel)
ScriptKiddieShieldTask=Schakel Script Kiddie Shield in. Het blokkeert alle soorten scriptuitvoering: batchbestanden, PowerShell, VBScript, Python, Node en soortgelijke buiten Windows en Program Files, scripthosts zoals wscript en mshta, en Office-macro's. Windows Script Host is uitgeschakeld, PowerShell voert ondertekende scripts alleen uit in Constrained Language Mode en scriptbestanden worden geopend in een alleen-lezen-viewer in plaats van te worden uitgevoerd. Dit is opzettelijk streng en verbreekt scripts en ontwikkelaarstools die van buiten Program Files worden uitgevoerd.
ScriptKiddieShieldAuditTask=Alleen loggen: registreer wat er zou worden geblokkeerd zonder het te stoppen (het beleid wordt nog steeds toegepast). Gebruik dit eerst een paar dagen als u het niet zeker weet.
ScriptKiddieShieldNotEnabled=Gnyida is geïnstalleerd, maar Script Kiddie Shield kan niet worden ingeschakeld (afsluitcode %1). Details staan in %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Script Kiddie Shield kon niet worden verwijderd, dus het verwijderen is geannuleerd. Het scriptbeleid zou anders van kracht blijven zonder het programma dat het beheert.
StatusStarting=Vanaf Gnyida...
ExploitShieldStartFailed=Het installatieprogramma kan de automatische exploitbeveiliging niet inschakelen.
ExploitShieldScheduleFailed=Setup kan automatische exploitbeveiliging niet plannen. Details staan in het auditlogboek van ExploitShield.
AutoRotateNotEnabled=Gnyida is geïnstalleerd, maar de wachtwoordrotator kan niet worden ingeschakeld.%n%nDetails: %1
DotNetRequired=Gnyida heeft .NET Framework 4.8 nodig.%n%nJa: open de downloadpagina van Microsoft%nNee: installatie annuleren
DotNetRunAgain=Nadat u .NET Framework 4.8 heeft geïnstalleerd, voert u de installatie van Gnyida opnieuw uit.
UpgradeStopFailed=Gnyida kon niet worden gestopt vanwege de upgrade. Start de pc opnieuw op en voer de installatie opnieuw uit. Als dat niet helpt, rapporteer dan het probleem en stuur het installatielogboek mee.
UpgradeExploitShieldStopFailed=Setup kon de automatische exploitbeveiliging niet stoppen vóór de upgrade.
UpgradeExploitShieldScheduleFailed=Setup kon het oude schema voor exploitbeveiliging vóór de upgrade niet verwijderen.
InstallDirNotProtected=Gnyida moet worden geïnstalleerd onder Program Files, omdat het met volledige systeemrechten vanuit de installatiemap wordt uitgevoerd. Het is momenteel geïnstalleerd in %1, dat niet is beveiligd. Verwijder het en voer de installatie opnieuw uit.
UninstallExploitShieldStopFailed=Gnyida ExploitShield kon niet worden gestopt, dus de verwijdering is geannuleerd.
UninstallExploitShieldScheduleFailed=Het schema Gnyida ExploitShield kon niet worden verwijderd, dus het verwijderen is geannuleerd.
AutoRotateUninstallBlankFailed=Het verwijderen is gestopt, zodat u niet wordt buitengesloten. Gnyida kan het wachtwoord van dit account niet wissen, en als je nu de wachtwoordrotator verwijdert, kan het account een wachtwoord achterlaten dat niemand kent.%n%nDetails: %1%n%nLos het probleem op en verwijder het vervolgens opnieuw.
AutoRotateUninstallExeMissing=Het verwijderen is gestopt, zodat u niet wordt buitengesloten. De wachtwoordrotator is nog steeds gepland, maar het programmabestand ontbreekt, dus Gnyida kan het wachtwoord van dit account niet wissen. Installeer Gnyida opnieuw en verwijder het vervolgens.
