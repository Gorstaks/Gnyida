; Gnyida installer messages: Русский. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Русский
LanguageID=$0419
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Ротатор паролей (необязательно)
AutoRotateTask=Держите пароль этой учетной записи в тайне, даже от себя. При запуске компьютера пароль очищается, поэтому вы входите в систему без него. В момент входа в систему Gnyida меняет его на случайный пароль и повторяет это действие каждые 10 минут, пока вы находитесь в системе, поэтому пустой пароль работает только один раз при запуске, а украденный пароль перестает работать через несколько минут. Прежде чем вы включите это: пароли, сохраненные в вашем браузере и в Windows, могут быть потеряны, файлы, которые вы зашифровали с помощью Windows, могут стать нечитаемыми, после блокировки экрана вам может потребоваться перезагрузить компьютер, чтобы снова войти в систему, а приложения или запланированные задачи, использующие этот пароль, перестанут работать. Оставьте это, если вы не уверены.
ScriptKiddieShieldGroup=Блокировка скрипта (опционально)
ScriptKiddieShieldTask=Включите Script Kiddie Shield. Он блокирует выполнение сценариев любого типа: пакетные файлы, PowerShell, VBScript, Python, Node и подобные за пределами Windows и Program Files, хосты сценариев, такие как wscript и mshta, а также макросы Office. Windows Script Host отключен, PowerShell запускает подписанные сценарии только в Constrained Language Mode, а файлы сценариев открываются в средстве просмотра только для чтения, а не выполняются. Это намеренно строгое решение, которое нарушает работу сценариев и инструментов разработчика, запускаемых извне Program Files.
ScriptKiddieShieldAuditTask=Только журнал: записывайте то, что будет заблокировано, не останавливая его (политика по-прежнему применяется). Если вы не уверены, сначала используйте это в течение нескольких дней.
ScriptKiddieShieldNotEnabled=Gnyida установлен, но Script Kiddie Shield не удалось включить (код выхода %1). Подробности в %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Script Kiddie Shield не удалось удалить, поэтому удаление было отменено. В противном случае его политика сценариев осталась бы в силе без программы, которая ею управляет.
StatusStarting=Начинаем Gnyida...
ExploitShieldStartFailed=Программе установки не удалось включить автоматическую защиту от эксплойтов.
ExploitShieldScheduleFailed=Программе установки не удалось запланировать автоматическую защиту от эксплойтов. Подробности можно найти в журнале аудита ExploitShield.
AutoRotateNotEnabled=Gnyida установлен, но ротатор паролей включить не удалось.%n%nПодробности: %1
DotNetRequired=Gnyida нужен .NET Framework 4.8.%n%nДа: откройте страницу загрузки Microsoft.%nНет: отменить настройку
DotNetRunAgain=После установки .NET Framework 4.8 снова запустите установку Gnyida.
UpgradeStopFailed=Gnyida не удалось остановить для обновления. Перезагрузите компьютер и снова запустите установку. Если это не помогло, сообщите о проблеме и приложите журнал установки.
UpgradeExploitShieldStopFailed=Перед обновлением программе установки не удалось остановить автоматическую защиту от эксплойтов.
UpgradeExploitShieldScheduleFailed=Программе установки не удалось удалить старое расписание защиты от эксплойтов перед обновлением.
InstallDirNotProtected=Gnyida необходимо установить в Program Files, поскольку он запускается с полными системными правами из папки установки. В настоящее время он установлен в %1 и не защищен. Удалите его, затем снова запустите установку.
UninstallExploitShieldStopFailed=Gnyida ExploitShield не удалось остановить, поэтому удаление было отменено.
UninstallExploitShieldScheduleFailed=Расписание Gnyida ExploitShield не удалось удалить, поэтому удаление было отменено.
AutoRotateUninstallBlankFailed=Удаление было остановлено, чтобы вас не заблокировали. Пользователю Gnyida не удалось очистить пароль этой учетной записи, и удаление ротатора паролей может привести к тому, что пароль учетной записи останется никому неизвестным.%n%nПодробности: %1%n%nУстраните проблему, а затем удалите снова.
AutoRotateUninstallExeMissing=Удаление было остановлено, чтобы вас не заблокировали. Ротатор паролей все еще запланирован, но его программный файл отсутствует, поэтому Gnyida не может очистить пароль этой учетной записи. Установите Gnyida еще раз, затем удалите его.
