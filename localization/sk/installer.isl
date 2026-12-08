; Gnyida installer messages: Slovenčina. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Slovenčina
LanguageID=$041b
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Rotátor hesiel (voliteľné)
AutoRotateTask=Udržujte heslo tohto účtu v tajnosti, dokonca aj pred vami. Po spustení počítača sa heslo vymaže, takže sa prihlásite bez neho. Vo chvíli, keď sa prihlásite, Gnyida ho zmení na náhodné heslo a znova každých 10 minút, kým ste prihlásení, takže prázdne heslo funguje iba raz pri spustení a ukradnuté heslo prestane fungovať v priebehu niekoľkých minút. Skôr než toto zapnete: heslá uložené vo vašom prehliadači a vo Windowse sa môžu stratiť, súbory, ktoré ste zašifrovali pomocou Windowsu, sa môžu stať nečitateľnými, po uzamknutí obrazovky možno budete musieť reštartovať počítač, aby ste sa dostali späť, a aplikácie alebo naplánované úlohy, ktoré používajú toto heslo, prestanú fungovať. Toto nechajte vypnuté, pokiaľ si nie ste istý.
ScriptKiddieShieldGroup=Blokovanie skriptov (voliteľné)
ScriptKiddieShieldTask=Zapnite Script Kiddie Shield. Blokuje spúšťanie skriptov každého druhu: dávkové súbory, PowerShell, VBScript, Python, Node a podobné mimo Windows a Program Files, hostiteľov skriptov, ako sú wscript a mshta, a makrá balíka Office. Windows Script Host je vypnuté, PowerShell spúšťa podpísané skripty iba v Constrained Language Mode a súbory skriptov sa namiesto spustenia otvárajú v zobrazovači iba na čítanie. Toto je zámerne prísne a porušuje skripty a nástroje pre vývojárov, ktoré sa spúšťajú mimo Program Files.
ScriptKiddieShieldAuditTask=Len protokolovať: zaznamenávajte, čo by bolo zablokované bez toho, aby ste to zastavili (zásady sa stále uplatňujú). Ak si nie ste istí, použite ho najskôr niekoľko dní.
ScriptKiddieShieldNotEnabled=Aplikácia Gnyida je nainštalovaná, ale Script Kiddie Shield sa nepodarilo zapnúť (kód ukončenia %1). Podrobnosti sú v %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Script Kiddie Shield nebolo možné odstrániť, preto bolo odinštalovanie zrušené. Jeho politika skriptov by inak zostala na svojom mieste bez programu, ktorý ju spravuje.
StatusStarting=Spúšťa sa Gnyida...
ExploitShieldStartFailed=Inštalátoru sa nepodarilo zapnúť automatickú ochranu proti zneužitiu.
ExploitShieldScheduleFailed=Inštalátor nemohol naplánovať automatickú ochranu proti zneužitiu. Podrobnosti sú v denníku auditu ExploitShield.
AutoRotateNotEnabled=Aplikácia Gnyida je nainštalovaná, ale rotátor hesla sa nepodarilo zapnúť.%n%nPodrobnosti: %1
DotNetRequired=Gnyida potrebuje .NET Framework 4.8.%n%nÁno: otvorte stránku na stiahnutie spoločnosti Microsoft%nNie: zrušiť nastavenie
DotNetRunAgain=Po inštalácii .NET Framework 4.8 znova spustite nastavenie Gnyida.
UpgradeStopFailed=Gnyida nebolo možné zastaviť kvôli inovácii. Reštartujte počítač a znova spustite inštaláciu. Ak to nepomôže, nahláste problém a priložte denník nastavenia.
UpgradeExploitShieldStopFailed=Inštalačnému programu sa pred aktualizáciou nepodarilo zastaviť automatickú ochranu proti zneužitiu.
UpgradeExploitShieldScheduleFailed=Inštalačnému programu sa nepodarilo odstrániť starý plán ochrany pred zneužitím pred inováciou.
InstallDirNotProtected=Gnyida musí byť nainštalovaný pod Program Files, pretože beží s plnými systémovými právami zo svojho inštalačného priečinka. Momentálne je nainštalovaný v doméne %1, ktorá nie je chránená. Odinštalujte ho a potom znova spustite inštaláciu.
UninstallExploitShieldStopFailed=Aplikáciu Gnyida ExploitShield nebolo možné zastaviť, takže odinštalovanie bolo zrušené.
UninstallExploitShieldScheduleFailed=Plán Gnyida ExploitShield sa nepodarilo odstrániť, preto bolo odinštalovanie zrušené.
AutoRotateUninstallBlankFailed=Odinštalovanie bolo zastavené, takže nebudete zablokovaní. Gnyida nemohol vymazať heslo tohto účtu a odstránením rotátora hesiel by účet mohol zostať s heslom, ktoré nikto nepozná.%n%nPodrobnosti: %1%n%nOpravte problém a potom znova odinštalujte.
AutoRotateUninstallExeMissing=Odinštalovanie bolo zastavené, takže nebudete zablokovaní. Rotátor hesiel je stále naplánovaný, ale jeho programový súbor chýba, takže Gnyida nemôže vymazať heslo tohto účtu. Znova nainštalujte aplikáciu Gnyida a potom ju odinštalujte.
