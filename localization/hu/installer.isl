; Gnyida installer messages: Magyar. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Magyar
LanguageID=$040e
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Jelszóforgató (opcionális)
AutoRotateTask=Tartsa titokban ennek a fióknak a jelszavát, még maga előtt is. Amikor a számítógép elindul, a jelszó törlődik, így Ön anélkül jelentkezik be. A bejelentkezés pillanatában a Gnyida véletlenszerű jelszóra változtatja, majd 10 percenként, amíg Ön be van jelentkezve, így az üres jelszó indításonként csak egyszer működik, az ellopott jelszó pedig perceken belül leáll. Mielőtt bekapcsolná ezt: előfordulhat, hogy a böngészőben és a Windows rendszerben mentett jelszavak elvesznek, a Windows rendszerrel titkosított fájlok olvashatatlanná válhatnak, a képernyő zárolása után előfordulhat, hogy újra kell indítania a számítógépet a visszalépéshez, és az ezt a jelszót használó alkalmazások vagy ütemezett feladatok leállnak. Hagyja ezt, hacsak nem biztos benne.
ScriptKiddieShieldGroup=Szkript blokkolása (opcionális)
ScriptKiddieShieldTask=Kapcsolja be a következőt: Script Kiddie Shield. Mindenféle szkript-végrehajtást blokkol: kötegfájlok, PowerShell, VBScript, Python, Node és hasonlók a Windowson és a Program Files-on kívül, szkriptgazdagépek, például wscript és mshta, valamint Office makrók. A(z) Windows Script Host ki van kapcsolva, a PowerShell aláírt szkripteket csak a(z) Constrained Language Mode alkalmazásban futtat, a szkriptfájlok pedig csak olvasható megjelenítőben nyílnak meg futás helyett. Ez szándékosan szigorú, és megszakítja a Program Files-on kívülről futó szkripteket és fejlesztői eszközöket.
ScriptKiddieShieldAuditTask=Csak naplózás: rögzítse, hogy mi lenne blokkolva anélkül, hogy leállítaná (a házirend továbbra is érvényes). Használja ezt először néhány napig, ha nem biztos benne.
ScriptKiddieShieldNotEnabled=A(z) Gnyida telepítve van, de a(z) Script Kiddie Shield nem kapcsolható be (kilépési kód: %1). A részletek itt találhatók: %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=A(z) Script Kiddie Shield nem távolítható el, ezért az eltávolítást megszakították. A szkript házirendje egyébként a helyén maradna az azt kezelő program nélkül.
StatusStarting=Kezdés: Gnyida...
ExploitShieldStartFailed=A telepítő nem tudta bekapcsolni az automatikus kihasználás elleni védelmet.
ExploitShieldScheduleFailed=A telepítő nem tudta ütemezni az automatikus kihasználás elleni védelmet. A részletek a ExploitShield ellenőrzési naplójában találhatók.
AutoRotateNotEnabled=A(z) Gnyida telepítve van, de a jelszóforgató nem kapcsolható be.%n%nRészletek: %1
DotNetRequired=A(z) Gnyida számára .NET Framework 4.8 szükséges.%n%nIgen: nyissa meg a Microsoft letöltési oldalát%nNem: a beállítás megszakítása
DotNetRunAgain=A .NET Framework 4.8 telepítése után futtassa újra a Gnyida telepítését.
UpgradeStopFailed=A(z) Gnyida alkalmazást nem lehetett leállítani a frissítés miatt. Indítsa újra a számítógépet, és futtassa újra a telepítést. Ha ez nem segít, kérjük, jelentse a problémát, és mellékelje a beállítási naplót.
UpgradeExploitShieldStopFailed=A telepítés nem tudta leállítani az automatikus kihasználás elleni védelmet a frissítés előtt.
UpgradeExploitShieldScheduleFailed=A telepítő nem tudta eltávolítani a régi kihasználásvédelmi ütemezést a frissítés előtt.
InstallDirNotProtected=A(z) Gnyida alkalmazást a(z) Program Files alá kell telepíteni, mert teljes rendszerjoggal fut a telepítési mappájából. Jelenleg a(z) %1 webhelyen van telepítve, amely nem védett. Távolítsa el, majd futtassa újra a telepítést.
UninstallExploitShieldStopFailed=A(z) Gnyida ExploitShield nem állítható le, ezért az eltávolítást megszakították.
UninstallExploitShieldScheduleFailed=A(z) Gnyida ExploitShield ütemezését nem sikerült eltávolítani, ezért az eltávolítást megszakították.
AutoRotateUninstallBlankFailed=Az eltávolítást leállították, nehogy ki legyen zárva. A(z) Gnyida nem tudta törölni a fiók jelszavát, és ha most eltávolítja a jelszóforgatót, előfordulhat, hogy a fiók olyan jelszóval marad, amelyet senki sem ismer.%n%nRészletek: %1%n%nJavítsa ki a problémát, majd távolítsa el újra.
AutoRotateUninstallExeMissing=Az eltávolítást leállították, nehogy ki legyen zárva. A jelszóforgató továbbra is ütemezett, de a programfájlja hiányzik, így a(z) Gnyida nem tudja törölni a fiók jelszavát. Telepítse újra a(z) Gnyida alkalmazást, majd távolítsa el.
