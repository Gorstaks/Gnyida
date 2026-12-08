; Gnyida installer messages: Türkçe. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Türkçe
LanguageID=$041f
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Şifre döndürücü (isteğe bağlı)
AutoRotateTask=Bu hesabın şifresini sizden bile gizli tutun. Bilgisayar başlatıldığında parola silinir, böylece parola olmadan oturum açarsınız. Oturum açtığınız anda, Gnyida bunu rastgele bir parolayla değiştirir ve oturum açtığınız süre boyunca her 10 dakikada bir tekrarlar; böylece boş parola, başlangıçta yalnızca bir kez çalışır ve çalınan parola birkaç dakika içinde çalışmayı durdurur. Bunu açmadan önce: tarayıcınızda ve Windows'ta kayıtlı şifreler kaybolabilir, Windows ile şifrelediğiniz dosyalar okunamaz hale gelebilir, ekranı kilitledikten sonra tekrar giriş yapmak için bilgisayarı yeniden başlatmanız gerekebilir ve bu şifreyi kullanan uygulamalar veya zamanlanmış görevler çalışmayı durduracaktır. Emin olmadığınız sürece bunu bırakın.
ScriptKiddieShieldGroup=Komut dosyası engelleme (isteğe bağlı)
ScriptKiddieShieldTask=Script Kiddie Shield'yi açın. Her türden komut dosyasının yürütülmesini engeller: toplu iş dosyaları, PowerShell, VBScript, Python, Node ve Windows ve Program Files dışındaki benzerleri, wscript ve mshta gibi komut dosyası ana bilgisayarları ve Office makroları. Windows Script Host kapalıdır, PowerShell imzalı komut dosyalarını yalnızca Constrained Language Mode'da çalıştırır ve komut dosyası dosyaları çalıştırmak yerine salt okunur bir görüntüleyicide açılır. Bu kasıtlı olarak katı bir kuraldır ve Program Files dışından çalıştırılan komut dosyalarını ve geliştirici araçlarını ihlal eder.
ScriptKiddieShieldAuditTask=Yalnızca günlüğe kaydet: nelerin engelleneceğini durdurmadan kaydedin (ilke hala geçerlidir). Emin değilseniz önce bunu birkaç gün kullanın.
ScriptKiddieShieldNotEnabled=Gnyida yüklendi, ancak Script Kiddie Shield açılamadı (çıkış kodu %1). Ayrıntılar %ProgramData%\ScriptKiddieShield\shield.log. içindedir
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Script Kiddie Shield kaldırılamadığı için kaldırma işlemi iptal edildi. Aksi takdirde komut dosyası politikası, onu yöneten program olmadan yerinde kalacaktır.
StatusStarting=Gnyida başlatılıyor...
ExploitShieldStartFailed=Kurulum, otomatik yararlanma korumasını etkinleştiremedi.
ExploitShieldScheduleFailed=Kurulum, otomatik yararlanma korumasını planlayamadı. Ayrıntılar ExploitShield denetim günlüğündedir.
AutoRotateNotEnabled=Gnyida yüklendi ancak şifre döndürücü açılamadı.%n%nAyrıntılar: %1
DotNetRequired=Gnyida'in .NET Framework 4.8'a ihtiyacı var.%n%nEvet: Microsoft'un indirme sayfasını açın%nHayır: kurulumu iptal et
DotNetRunAgain=.NET Framework 4.8'ı yükledikten sonra Gnyida kurulumunu tekrar çalıştırın.
UpgradeStopFailed=Gnyida yükseltme için durdurulamadı. PC'yi yeniden başlatın ve kurulumu tekrar çalıştırın. Bu işe yaramazsa lütfen sorunu bildirin ve kurulum günlüğünü ekleyin.
UpgradeExploitShieldStopFailed=Kurulum, yükseltme işleminden önce otomatik yararlanma korumasını durduramadı.
UpgradeExploitShieldScheduleFailed=Kurulum, yükseltmeden önce eski yararlanmaya karşı koruma zamanlamasını kaldıramadı.
InstallDirNotProtected=Gnyida, kendi yükleme klasöründen tüm sistem haklarıyla çalıştığı için Program Files altına kurulmalıdır. Şu anda korunmayan %1'da yüklü. Kaldırın ve kurulumu tekrar çalıştırın.
UninstallExploitShieldStopFailed=Gnyida ExploitShield durdurulamadığı için kaldırma işlemi iptal edildi.
UninstallExploitShieldScheduleFailed=Gnyida ExploitShield programı kaldırılamadığı için kaldırma işlemi iptal edildi.
AutoRotateUninstallBlankFailed=Kilitlenmemeniz için kaldırma işlemi durduruldu. Gnyida bu hesabın şifresini temizleyemedi ve şifre döndürücüyü şimdi kaldırmak, hesabın kimsenin bilmediği bir şifreyle kalmasına neden olabilir.%n%nAyrıntılar: %1%n%nSorunu düzeltin ve ardından tekrar kaldırın.
AutoRotateUninstallExeMissing=Kilitlenmemeniz için kaldırma işlemi durduruldu. Şifre döndürücü hâlâ planlanmış ancak program dosyası eksik, dolayısıyla Gnyida bu hesabın şifresini temizleyemiyor. Gnyida'ı tekrar yükleyin, ardından kaldırın.
