; Gnyida installer messages: Hrvatski. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Hrvatski
LanguageID=$041a
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Rotator zaporki (neobavezno)
AutoRotateTask=Neka lozinka ovog računa bude tajna, čak i od vas. Kada se PC pokrene, lozinka se briše, tako da se prijavljujete bez nje. U trenutku kada se prijavite, Gnyida je mijenja u nasumičnu lozinku i ponovno svakih 10 minuta dok ste prijavljeni, tako da prazna lozinka radi samo jednom po pokretanju, a ukradena lozinka prestaje raditi u roku od nekoliko minuta. Prije nego što ovo uključite: lozinke spremljene u vašem pregledniku iu sustavu Windows mogu se izgubiti, datoteke koje ste šifrirali pomoću sustava Windows mogu postati nečitljive, nakon zaključavanja zaslona možda ćete morati ponovno pokrenuti računalo da biste se vratili, a aplikacije ili planirani zadaci koji koriste ovu lozinku prestat će raditi. Ostavite ovo isključeno osim ako niste sigurni.
ScriptKiddieShieldGroup=Blokiranje skripti (izborno)
ScriptKiddieShieldTask=Uključite Script Kiddie Shield. Blokira izvršavanje skripti svake vrste: skupne datoteke, PowerShell, VBScript, Python, Node i slično izvan Windowsa i Program Files, hostove skripti kao što su wscript i mshta i Officeove makronaredbe. Windows Script Host je isključen, PowerShell pokreće potpisane skripte samo u Constrained Language Mode, a datoteke skripti otvaraju se u pregledniku samo za čitanje umjesto da se izvode. Ovo je namjerno strogo i kvari skripte i razvojne alate koji se pokreću izvan Program Files.
ScriptKiddieShieldAuditTask=Samo zapisnik: zabilježite ono što bi se blokiralo bez zaustavljanja (pravilo se i dalje primjenjuje). Koristite ovo prvo nekoliko dana ako niste sigurni.
ScriptKiddieShieldNotEnabled=Gnyida je instaliran, ali Script Kiddie Shield nije moguće uključiti (izlazni kod %1). Pojedinosti su u %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Script Kiddie Shield nije bilo moguće ukloniti, pa je deinstalacija otkazana. Njegova politika skripte inače bi ostala na snazi bez programa koji njime upravlja.
StatusStarting=Počinje Gnyida...
ExploitShieldStartFailed=Postavljanje nije moglo uključiti automatsku zaštitu od iskorištavanja.
ExploitShieldScheduleFailed=Postavljanje nije moglo zakazati automatsku zaštitu od iskorištavanja. Pojedinosti su u zapisniku revizije ExploitShield.
AutoRotateNotEnabled=Gnyida je instaliran, ali se rotator zaporki ne može uključiti.%n%nPojedinosti: %1
DotNetRequired=Gnyida treba .NET Framework 4.8.%n%nDa: otvorite Microsoftovu stranicu za preuzimanje%nNe: poništi postavljanje
DotNetRunAgain=Nakon instaliranja .NET Framework 4.8, ponovno pokrenite Gnyida za postavljanje.
UpgradeStopFailed=Gnyida nije moguće zaustaviti zbog nadogradnje. Ponovno pokrenite računalo i ponovno pokrenite postavljanje. Ako to ne pomogne, prijavite problem i uključite zapisnik postavljanja.
UpgradeExploitShieldStopFailed=Postavljanje nije moglo zaustaviti automatsku zaštitu od iskorištavanja prije nadogradnje.
UpgradeExploitShieldScheduleFailed=Postavljanje nije moglo ukloniti stari raspored zaštite od iskorištavanja prije nadogradnje.
InstallDirNotProtected=Gnyida se mora instalirati pod Program Files, jer radi s punim sistemskim pravima iz svoje instalacijske mape. Trenutno je instaliran u %1, koji nije zaštićen. Deinstalirajte ga, a zatim ponovno pokrenite postavljanje.
UninstallExploitShieldStopFailed=Gnyida ExploitShield nije bilo moguće zaustaviti, pa je deinstalacija otkazana.
UninstallExploitShieldScheduleFailed=Raspored Gnyida ExploitShield nije se mogao ukloniti, pa je deinstalacija otkazana.
AutoRotateUninstallBlankFailed=Deinstalacija je zaustavljena kako ne biste ostali bez pristupa. Gnyida nije mogao izbrisati zaporku ovog računa, a uklanjanjem rotatora zaporke sada bi račun mogao ostati sa zaporkom koju nitko ne zna.%n%nPojedinosti: %1%n%nRiješite problem, a zatim ponovno deinstalirajte.
AutoRotateUninstallExeMissing=Deinstalacija je zaustavljena kako ne biste ostali bez pristupa. Rotator zaporki je još uvijek zakazan, ali njegova programska datoteka nedostaje, tako da Gnyida ne može izbrisati zaporku ovog računa. Ponovno instalirajte Gnyida, a zatim ga deinstalirajte.
DashboardLanguageTitle=Jezik nadzorne ploče
DashboardLanguageSubtitle=Odaberite jezik Gnyida izbornika u programskoj traci i prozora postavki.
DashboardLanguageLabel=Jezik:
DashboardLanguageAuto=Automatski (prema rasporedu tipkovnice)
