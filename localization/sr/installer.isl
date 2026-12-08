; Gnyida installer messages: Srpski. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Srpski
LanguageID=$241a
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Rotator lozinke (opciono)
AutoRotateTask=Čuvajte lozinku ovog naloga u tajnosti, čak i od vas. Kada se računar pokrene, lozinka se briše, tako da se prijavljujete bez nje. U trenutku kada se prijavite, Gnyida je menja u nasumičnu lozinku, i ponovo svakih 10 minuta dok ste prijavljeni, tako da prazna lozinka radi samo jednom pri pokretanju, a ukradena lozinka prestaje da funkcioniše za nekoliko minuta. Pre nego što ovo uključite: lozinke sačuvane u vašem pretraživaču i u Vindovs-u mogu biti izgubljene, datoteke koje ste šifrovali pomoću Vindovs-a mogu postati nečitljivi, nakon zaključavanja ekrana možda ćete morati da ponovo pokrenete računar da biste se vratili, a aplikacije ili zakazani zadaci koji koriste ovu lozinku će prestati da rade. Ostavite ovo isključeno osim ako niste sigurni.
ScriptKiddieShieldGroup=Blokiranje skripte (opciono)
ScriptKiddieShieldTask=Uključite Script Kiddie Shield. Blokira izvršavanje skripte svake vrste: batch datoteke, PoverShell, VBScript, Pithon, Node i slično van Vindovs-a i Program Files, hostove skripte kao što su vscript i mshta, i Office makroe. Windows Script Host je isključen, PoverShell pokreće potpisane skripte samo u Constrained Language Mode, a datoteke skripte se otvaraju u prikazivaču samo za čitanje umesto da se pokreću. Ovo je namerno strogo i razbija skripte i alatke za programere koji se pokreću izvan Program Files.
ScriptKiddieShieldAuditTask=Samo evidencija: beležite šta bi bilo blokirano bez zaustavljanja (smernica se i dalje primenjuje). Koristite ovo prvo nekoliko dana ako niste sigurni.
ScriptKiddieShieldNotEnabled=Gnyida je instaliran, ali Script Kiddie Shield nije mogao da se uključi (izlazni kod %1). Detalji su u %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Script Kiddie Shield nije bilo moguće ukloniti, pa je deinstalacija otkazana. Njegova politika skripta bi inače ostala na mestu bez programa koji njime upravlja.
StatusStarting=Počevši od Gnyida...
ExploitShieldStartFailed=Instalacija nije mogla da uključi automatsku zaštitu od eksploatacije.
ExploitShieldScheduleFailed=Instalacija nije mogla da zakaže automatsku zaštitu od eksploatacije. Detalji se nalaze u evidenciji revizije ExploitShield.
AutoRotateNotEnabled=Gnyida je instaliran, ali rotator lozinke nije mogao da se uključi.%n%nDetalji: %1
DotNetRequired=Gnyida treba .NET Framework 4.8.%n%nDa: otvorite Microsoftovu stranicu za preuzimanje%nNe: otkažite podešavanje
DotNetRunAgain=Nakon što instalirate .NET Framework 4.8, ponovo pokrenite Gnyida podešavanje.
UpgradeStopFailed=Gnyida nije bilo moguće zaustaviti radi nadogradnje. Ponovo pokrenite računar i ponovo pokrenite podešavanje. Ako to ne pomogne, prijavite problem i uključite dnevnik podešavanja.
UpgradeExploitShieldStopFailed=Instalacija nije mogla da zaustavi automatsku zaštitu od eksploatacije pre nadogradnje.
UpgradeExploitShieldScheduleFailed=Instalacija nije mogla da ukloni stari raspored zaštite od eksploatacije pre nadogradnje.
InstallDirNotProtected=Gnyida mora biti instaliran pod Program Files, jer radi sa punim sistemskim pravima iz svog instalacionog direktorijuma. Trenutno je instaliran u %1, koji nije zaštićen. Deinstalirajte ga, a zatim ponovo pokrenite podešavanje.
UninstallExploitShieldStopFailed=Gnyida ExploitShield nije bilo moguće zaustaviti, pa je deinstalacija otkazana.
UninstallExploitShieldScheduleFailed=Raspored Gnyida ExploitShield nije mogao da se ukloni, pa je deinstalacija otkazana.
AutoRotateUninstallBlankFailed=Deinstaliranje je zaustavljeno da ne biste ostali zaključani. Gnyida nije mogao da obriše lozinku ovog naloga, a uklanjanje rotatora lozinke sada može da napusti nalog sa lozinkom koju niko ne zna.%n%nDetalji: %1%n%nRešite problem, a zatim ponovo deinstalirajte.
AutoRotateUninstallExeMissing=Deinstaliranje je zaustavljeno da ne biste ostali zaključani. Rotator lozinke je još uvek zakazan, ali nedostaje njegov programski fajl, tako da Gnyida ne može da obriše lozinku ovog naloga. Ponovo instalirajte Gnyida, a zatim ga deinstalirajte.
