; Gnyida installer messages: Українська. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Українська
LanguageID=$0422
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Ротатор паролів (необов'язково)
AutoRotateTask=Тримайте пароль цього облікового запису в таємниці навіть від вас. Під час запуску ПК пароль видаляється, тому ви входите без нього. У той момент, коли ви входите в систему, Gnyida змінює його на випадковий пароль і знову кожні 10 хвилин, поки ви входите в систему, тому порожній пароль працює лише один раз за початок, а викрадений пароль перестає працювати протягом кількох хвилин. Перш ніж увімкнути це: паролі, збережені у вашому браузері та в Windows, можуть бути втрачені, файли, які ви зашифрували за допомогою Windows, можуть стати нечитабельними, після блокування екрана вам може знадобитися перезавантажити ПК, щоб повернутися, а програми або заплановані завдання, які використовують цей пароль, перестануть працювати. Залиште це, якщо ви не впевнені.
ScriptKiddieShieldGroup=Блокування скриптів (необов'язково)
ScriptKiddieShieldTask=Увімкніть Script Kiddie Shield. Він блокує виконання сценаріїв будь-якого типу: пакетні файли, PowerShell, VBScript, Python, Node тощо за межами Windows і Program Files, хости сценаріїв, такі як wscript і mshta, і макроси Office. Windows Script Host вимкнено, PowerShell запускає підписані сценарії лише в Constrained Language Mode, а файли сценаріїв відкриваються в засобі перегляду лише для читання, а не запускаються. Це навмисно суворо та порушує сценарії та інструменти розробника, які запускаються ззовні Program Files.
ScriptKiddieShieldAuditTask=Лише журнал: записуйте те, що буде заблоковано, не зупиняючи його (політика все ще застосовується). Якщо ви не впевнені, використовуйте це протягом кількох днів.
ScriptKiddieShieldNotEnabled=Gnyida встановлено, але Script Kiddie Shield не вдалося ввімкнути (код виходу %1). Подробиці в %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Script Kiddie Shield не вдалося видалити, тому видалення скасовано. Інакше його політика сценаріїв залишалася б на місці без програми, яка ним керує.
StatusStarting=Початок Gnyida...
ExploitShieldStartFailed=Програмі встановлення не вдалося ввімкнути автоматичний захист від експлойтів.
ExploitShieldScheduleFailed=Програмі встановлення не вдалося запланувати автоматичний захист від експлойтів. Подробиці містяться в журналі аудиту ExploitShield.
AutoRotateNotEnabled=Gnyida встановлено, але не вдалося ввімкнути ротатор паролів.%n%nПодробиці: %1
DotNetRequired=Gnyida потребує .NET Framework 4.8.%n%nТак: відкрийте сторінку завантаження Microsoft%nНі: скасувати налаштування
DotNetRunAgain=Після встановлення .NET Framework 4.8 знову запустіть установку Gnyida.
UpgradeStopFailed=Gnyida не вдалося зупинити для оновлення. Перезавантажте ПК і знову запустіть інсталяцію. Якщо це не допомогло, повідомте про проблему та додайте журнал налаштування.
UpgradeExploitShieldStopFailed=Програмі встановлення не вдалося зупинити автоматичний захист від експлойтів до оновлення.
UpgradeExploitShieldScheduleFailed=Програмі встановлення не вдалося видалити старий розклад захисту від експлойтів до оновлення.
InstallDirNotProtected=Gnyida має бути встановлено під Program Files, оскільки він запускається з повними системними правами з папки встановлення. Наразі його встановлено в %1, яка не захищена. Видаліть його, а потім знову запустіть інсталяцію.
UninstallExploitShieldStopFailed=Gnyida ExploitShield не вдалося зупинити, тому видалення було скасовано.
UninstallExploitShieldScheduleFailed=Не вдалося видалити розклад Gnyida ExploitShield, тому видалення скасовано.
AutoRotateUninstallBlankFailed=Видалення зупинено, щоб ви не були заблоковані. Gnyida не зміг очистити пароль цього облікового запису, і якщо зараз видалити ротатор паролів, обліковий запис може залишитися з паролем, який ніхто не знає.%n%nПодробиці: %1%n%nВирішіть проблему, а потім знову видаліть.
AutoRotateUninstallExeMissing=Видалення зупинено, щоб ви не були заблоковані. Ротатор паролів все ще заплановано, але його програмний файл відсутній, тому Gnyida не може очистити пароль цього облікового запису. Знову встановіть Gnyida, а потім видаліть його.
