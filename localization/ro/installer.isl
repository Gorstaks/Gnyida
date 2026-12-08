; Gnyida installer messages: Română. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Română
LanguageID=$0418
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Rotator de parole (opțional)
AutoRotateTask=Păstrați secretă parola acestui cont, chiar și pentru dvs. Când computerul pornește, parola este ștearsă, așa că vă conectați fără una. În momentul în care vă conectați, Gnyida o schimbă într-o parolă aleatorie și din nou la fiecare 10 minute în timp ce sunteți conectat, astfel încât parola goală funcționează o singură dată la pornire, iar o parolă furată nu mai funcționează în câteva minute. Înainte de a activa aceasta: parolele salvate în browser și în Windows se pot pierde, fișierele pe care le-ați criptat cu Windows pot deveni ilizibile, după blocarea ecranului, poate fi necesar să reporniți computerul pentru a reveni, iar aplicațiile sau activitățile programate care folosesc această parolă nu vor mai funcționa. Lasă asta dezactivat dacă nu ești sigur.
ScriptKiddieShieldGroup=Blocarea scripturilor (opțional)
ScriptKiddieShieldTask=Activați Script Kiddie Shield. Acesta blochează execuția de scripturi de orice fel: fișiere batch, PowerShell, VBScript, Python, Node și similare în afara Windows și Program Files, gazde de script precum wscript și mshta și macrocomenzi Office. Windows Script Host este dezactivat, PowerShell rulează scripturi semnate numai în Constrained Language Mode, iar fișierele de script se deschid într-un vizualizator numai pentru citire în loc să ruleze. Acest lucru este strict strict și încalcă scripturile și instrumentele de dezvoltare care rulează din afara Program Files.
ScriptKiddieShieldAuditTask=Numai jurnal: înregistrați ceea ce ar fi blocat fără a-l opri (politica este încă aplicată). Folosește-l mai întâi câteva zile dacă nu ești sigur.
ScriptKiddieShieldNotEnabled=Gnyida este instalat, dar Script Kiddie Shield nu a putut fi activat (codul de ieșire %1). Detaliile sunt în %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Script Kiddie Shield nu a putut fi eliminat, așa că dezinstalarea a fost anulată. În caz contrar, politica sa de script ar rămâne în vigoare fără programul care o gestionează.
StatusStarting=Începând cu Gnyida...
ExploitShieldStartFailed=Configurarea nu a putut activa protecția automată împotriva exploatării.
ExploitShieldScheduleFailed=Configurarea nu a putut programa protecția automată împotriva exploatării. Detaliile sunt în jurnalul de audit ExploitShield.
AutoRotateNotEnabled=Gnyida este instalat, dar rotatorul de parole nu a putut fi activat.%n%nDetalii: %1
DotNetRequired=Gnyida are nevoie de .NET Framework 4.8.%n%nDa: deschideți pagina de descărcare a Microsoft%nNu: anulați configurarea
DotNetRunAgain=După instalarea .NET Framework 4.8, rulați din nou configurarea Gnyida.
UpgradeStopFailed=Gnyida nu a putut fi oprit pentru upgrade. Reporniți computerul și rulați din nou configurarea. Dacă acest lucru nu ajută, vă rugăm să raportați problema și să includeți jurnalul de configurare.
UpgradeExploitShieldStopFailed=Configurarea nu a putut opri protecția automată împotriva exploatării înainte de actualizare.
UpgradeExploitShieldScheduleFailed=Configurarea nu a putut elimina vechiul program de protecție împotriva exploatării înainte de actualizare.
InstallDirNotProtected=Gnyida trebuie instalat sub Program Files, deoarece rulează cu drepturi complete de sistem din folderul său de instalare. Este instalat în prezent în %1, care nu este protejat. Dezinstalați-l, apoi rulați din nou configurarea.
UninstallExploitShieldStopFailed=Gnyida ExploitShield nu a putut fi oprit, așa că dezinstalarea a fost anulată.
UninstallExploitShieldScheduleFailed=Programarea Gnyida ExploitShield nu a putut fi eliminată, așa că dezinstalarea a fost anulată.
AutoRotateUninstallBlankFailed=Dezinstalarea a fost oprită, astfel încât să nu fiți blocat. Gnyida nu a putut șterge parola acestui cont, iar eliminarea rotatorului de parole acum ar putea lăsa contul cu o parolă pe care nimeni nu o cunoaște.%n%nDetalii: %1%n%nRemediați problema, apoi dezinstalați din nou.
AutoRotateUninstallExeMissing=Dezinstalarea a fost oprită, astfel încât să nu fiți blocat. Rotatorul de parole este încă programat, dar fișierul său de program lipsește, așa că Gnyida nu poate șterge parola acestui cont. Instalați din nou Gnyida, apoi dezinstalați-l.
