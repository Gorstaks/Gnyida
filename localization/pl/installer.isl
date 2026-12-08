; Gnyida installer messages: Polski. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Polski
LanguageID=$0415
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Rotator haseł (opcjonalnie)
AutoRotateTask=Zachowaj hasło do tego konta w tajemnicy, nawet przed sobą. Po uruchomieniu komputera hasło zostaje usunięte, więc logujesz się bez niego. W chwili, gdy się logujesz, Gnyida zmienia je na losowe hasło i ponownie co 10 minut, gdy jesteś zalogowany, więc puste hasło działa tylko raz na uruchomienie, a skradzione hasło przestaje działać w ciągu kilku minut. Zanim włączysz tę opcję: hasła zapisane w przeglądarce i w systemie Windows mogą zostać utracone, pliki zaszyfrowane w systemie Windows mogą stać się nieczytelne, po zablokowaniu ekranu konieczne może być ponowne uruchomienie komputera, aby wrócić do niego, a aplikacje lub zaplanowane zadania korzystające z tego hasła przestaną działać. Zostaw to, jeśli nie jesteś pewien.
ScriptKiddieShieldGroup=Blokowanie skryptów (opcjonalnie)
ScriptKiddieShieldTask=Włącz Script Kiddie Shield. Blokuje wykonywanie skryptów każdego rodzaju: pliki wsadowe, PowerShell, VBScript, Python, Node i podobne poza Windows i Program Files, hosty skryptów, takie jak wscript i mshta oraz makra pakietu Office. Windows Script Host jest wyłączone, PowerShell uruchamia podpisane skrypty tylko w Constrained Language Mode, a pliki skryptów otwierają się w przeglądarce tylko do odczytu, zamiast działać. Jest to celowo rygorystyczne i łamie skrypty i narzędzia programistyczne działające z zewnątrz Program Files.
ScriptKiddieShieldAuditTask=Tylko rejestruj: zapisz, co zostałoby zablokowane bez zatrzymywania tego (zasada jest nadal stosowana). Jeśli nie jesteś pewien, użyj tego najpierw przez kilka dni.
ScriptKiddieShieldNotEnabled=Program Gnyida jest zainstalowany, ale nie można włączyć programu Script Kiddie Shield (kod zakończenia %1). Szczegóły znajdują się w %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Nie można usunąć aplikacji Script Kiddie Shield, dlatego dezinstalacja została anulowana. W przeciwnym razie zasady dotyczące skryptów pozostałyby niezmienione bez programu, który nimi zarządza.
StatusStarting=Rozpoczęcie Gnyida...
ExploitShieldStartFailed=Instalator nie mógł włączyć automatycznej ochrony przed exploitami.
ExploitShieldScheduleFailed=Instalator nie mógł zaplanować automatycznej ochrony przed exploitami. Szczegóły znajdują się w dzienniku kontrolnym ExploitShield.
AutoRotateNotEnabled=Aplikacja Gnyida jest zainstalowana, ale nie można włączyć rotatora haseł.%n%nSzczegóły: %1
DotNetRequired=Gnyida potrzebuje .NET Framework 4.8.%n%nTak: otwórz stronę pobierania firmy Microsoft%nNie: anuluj konfigurację
DotNetRunAgain=Po zainstalowaniu programu .NET Framework 4.8 uruchom ponownie instalację programu Gnyida.
UpgradeStopFailed=Nie można zatrzymać aplikacji Gnyida w celu aktualizacji. Uruchom ponownie komputer i ponownie uruchom instalację. Jeśli to nie pomoże, zgłoś problem i dołącz dziennik instalacji.
UpgradeExploitShieldStopFailed=Instalator nie mógł zatrzymać automatycznej ochrony przed exploitami przed aktualizacją.
UpgradeExploitShieldScheduleFailed=Instalator nie mógł usunąć starego harmonogramu ochrony przed exploitami przed aktualizacją.
InstallDirNotProtected=Aplikacja Gnyida musi zostać zainstalowana w lokalizacji Program Files, ponieważ działa z pełnymi uprawnieniami systemowymi z folderu instalacyjnego. Jest obecnie zainstalowany w %1, który nie jest chroniony. Odinstaluj go, a następnie ponownie uruchom instalację.
UninstallExploitShieldStopFailed=Nie można zatrzymać programu Gnyida ExploitShield, dlatego dezinstalacja została anulowana.
UninstallExploitShieldScheduleFailed=Nie można usunąć harmonogramu Gnyida ExploitShield, dlatego dezinstalacja została anulowana.
AutoRotateUninstallBlankFailed=Dezinstalacja została zatrzymana, więc nie zostaniesz zablokowany. Gnyida nie mógł wyczyścić hasła do tego konta, a usunięcie narzędzia rotacji haseł może spowodować pozostawienie konta z hasłem, którego nikt nie zna.%n%nSzczegóły: %1%n%nNapraw problem, a następnie odinstaluj ponownie.
AutoRotateUninstallExeMissing=Dezinstalacja została zatrzymana, więc nie zostaniesz zablokowany. Narzędzie do rotacji haseł jest nadal zaplanowane, ale brakuje pliku programu, więc Gnyida nie może wyczyścić hasła do tego konta. Zainstaluj ponownie aplikację Gnyida, a następnie odinstaluj ją.
