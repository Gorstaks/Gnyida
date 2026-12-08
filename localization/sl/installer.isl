; Gnyida installer messages: Slovenski. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Slovenski
LanguageID=$0424
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Rotator gesel (neobvezno)
AutoRotateTask=Geslo tega računa naj ostane skrivnost, tudi pred vami. Ko se računalnik zažene, se geslo izbriše, tako da se prijavite brez njega. V trenutku, ko se prijavite, ga Gnyida spremeni v naključno geslo in znova vsakih 10 minut, ko ste prijavljeni, tako da prazno geslo deluje samo enkrat na začetek, ukradeno geslo pa preneha delovati v nekaj minutah. Preden to vklopite: gesla, shranjena v vašem brskalniku in v sistemu Windows, se lahko izgubijo, datoteke, ki ste jih šifrirali s sistemom Windows, lahko postanejo neberljive, po zaklepanju zaslona boste morda morali znova zagnati računalnik, da se vrnete vanj, in aplikacije ali načrtovana opravila, ki uporabljajo to geslo, bodo prenehala delovati. Pustite to izključeno, razen če ste prepričani.
ScriptKiddieShieldGroup=Blokiranje skripta (neobvezno)
ScriptKiddieShieldTask=Vklopi Script Kiddie Shield. Blokira izvajanje skriptov vseh vrst: paketne datoteke, PowerShell, VBScript, Python, Node in podobno zunaj sistema Windows in Program Files, gostitelje skriptov, kot sta wscript in mshta, ter Officeove makre. Windows Script Host je izklopljen, lupina PowerShell izvaja podpisane skripte samo v Constrained Language Mode, datoteke s skripti pa se namesto izvajanja odprejo v pregledovalniku samo za branje. To je namenoma strogo in krši skripte in orodja za razvijalce, ki se izvajajo zunaj Program Files.
ScriptKiddieShieldAuditTask=Samo beleženje: zabeležite, kaj bi bilo blokirano, ne da bi to zaustavili (pravilnik se še vedno uporablja). Če niste prepričani, to najprej uporabite nekaj dni.
ScriptKiddieShieldNotEnabled=Gnyida je nameščen, vendar Script Kiddie Shield ni bilo mogoče vklopiti (izhodna koda %1). Podrobnosti so v %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Script Kiddie Shield ni bilo mogoče odstraniti, zato je bila odstranitev preklicana. Njegova skriptna politika bi sicer ostala v veljavi brez programa, ki ga upravlja.
StatusStarting=Začetek Gnyida ...
ExploitShieldStartFailed=Namestitev ni mogla vklopiti samodejne zaščite pred izkoriščanjem.
ExploitShieldScheduleFailed=Namestitev ni mogla načrtovati samodejne zaščite pred izkoriščanjem. Podrobnosti so v revizijskem dnevniku ExploitShield.
AutoRotateNotEnabled=Gnyida je nameščen, vendar rotatorja gesel ni bilo mogoče vklopiti.%n%nPodrobnosti: %1
DotNetRequired=Gnyida potrebuje .NET Framework 4.8.%n%nDa: odprite Microsoftovo stran za prenos%nNe: prekliči nastavitev
DotNetRunAgain=Po namestitvi .NET Framework 4.8 znova zaženite namestitev Gnyida.
UpgradeStopFailed=Gnyida ni bilo mogoče ustaviti zaradi nadgradnje. Znova zaženite računalnik in znova zaženite namestitev. Če to ne pomaga, prijavite težavo in vključite dnevnik nastavitev.
UpgradeExploitShieldStopFailed=Namestitev ni mogla ustaviti samodejne zaščite pred izkoriščanjem pred nadgradnjo.
UpgradeExploitShieldScheduleFailed=Namestitev ni mogla odstraniti starega urnika zaščite pred izkoriščanjem pred nadgradnjo.
InstallDirNotProtected=Gnyida mora biti nameščen pod Program Files, ker se izvaja s polnimi sistemskimi pravicami iz namestitvene mape. Trenutno je nameščen v %1, ki ni zaščiten. Odstranite ga in nato znova zaženite namestitev.
UninstallExploitShieldStopFailed=Gnyida ExploitShield ni bilo mogoče ustaviti, zato je bila odstranitev preklicana.
UninstallExploitShieldScheduleFailed=Razporeda Gnyida ExploitShield ni bilo mogoče odstraniti, zato je bila odstranitev preklicana.
AutoRotateUninstallBlankFailed=Odstranitev je bila ustavljena, da ne ostanete brez dostopa. Gnyida ni mogel počistiti gesla tega računa in če zdaj odstranite rotator gesel, lahko račun ostane z geslom, ki ga nihče ne pozna.%n%nPodrobnosti: %1%n%nOdpravite težavo in nato znova odstranite.
AutoRotateUninstallExeMissing=Odstranitev je bila ustavljena, da ne ostanete brez dostopa. Rotator gesel je še vedno načrtovan, vendar programska datoteka manjka, zato Gnyida ne more izbrisati gesla tega računa. Ponovno namestite Gnyida in ga nato odstranite.
