; Gnyida installer messages: 简体中文. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=简体中文
LanguageID=$0804
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=密码旋转器（可选）
AutoRotateTask=对该帐户的密码保密，即使对您也是如此。当电脑启动时，密码将被清除，因此您无需密码即可登录。您登录后，Gnyida 会将其更改为随机密码，并在您登录时每 10 分钟更改一次，因此空密码每次启动时只能使用一次，而被盗的密码会在几分钟内失效。在启用此功能之前：浏览器和 Windows 中保存的密码可能会丢失，使用 Windows 加密的文件可能变得无法读取，锁定屏幕后可能需要重新启动电脑才能重新进入，并且使用此密码的应用程序或计划任务将停止工作。除非您确定，否则请将其关闭。
ScriptKiddieShieldGroup=脚本阻止（可选）
ScriptKiddieShieldTask=打开Script Kiddie Shield。它会阻止各种脚本执行：批处理文件、PowerShell、VBScript、Python、Node 以及 Windows 和 Program Files 之外的类似脚本、wscript 和 mshta 等脚本主机以及 Office 宏。 Windows Script Host 已关闭，PowerShell 仅在 Constrained Language Mode 中运行签名脚本，并且脚本文件在只读查看器中打开而不是运行。这是故意严格的，并且会破坏从外部运行的脚本和开发人员工具 Program Files。
ScriptKiddieShieldAuditTask=仅记录：记录将被阻止的内容而不停止它（策略仍然适用）。如果您不确定，请先使用几天。
ScriptKiddieShieldNotEnabled=Gnyida 已安装，但无法打开 Script Kiddie Shield（退出代码 %1）。详细信息位于%ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=无法删除 Script Kiddie Shield，因此卸载被取消。否则，如果没有管理它的程序，它的脚本策略将保持不变。
StatusStarting=开始Gnyida...
ExploitShieldStartFailed=安装程序无法打开自动漏洞利用保护。
ExploitShieldScheduleFailed=安装程序无法安排自动漏洞利用保护。详细信息位于 ExploitShield 审核日志中。
AutoRotateNotEnabled=已安装 Gnyida，但无法打开密码轮转器。%n%n详细信息：%1
DotNetRequired=Gnyida需要.NET Framework 4.8。%n%n是：打开微软的下载页面%n否：取消设置
DotNetRunAgain=安装 .NET Framework 4.8 后，再次运行 Gnyida 安装程序。
UpgradeStopFailed=无法停止 Gnyida 进行升级。重新启动电脑并再次运行安装程序。如果这没有帮助，请报告问题并包含设置日志。
UpgradeExploitShieldStopFailed=安装程序无法在升级之前停止自动漏洞利用保护。
UpgradeExploitShieldScheduleFailed=安装程序无法在升级之前删除旧的漏洞利用保护计划。
InstallDirNotProtected=Gnyida 必须安装在 Program Files 下，因为它以完全系统权限从其安装文件夹运行。它当前安装在不受保护的 %1 中。卸载它，然后再次运行安装程序。
UninstallExploitShieldStopFailed=无法停止 Gnyida ExploitShield，因此卸载被取消。
UninstallExploitShieldScheduleFailed=无法删除 Gnyida ExploitShield 计划，因此卸载被取消。
AutoRotateUninstallBlankFailed=卸载已停止，因此您不会被锁定。 Gnyida 无法清除此帐户的密码，现在删除密码轮换器可能会导致该帐户的密码无人知晓。%n%n详细信息：%1%n%n修复问题，然后再次卸载。
AutoRotateUninstallExeMissing=卸载已停止，因此您不会被锁定。密码轮换器仍在计划中，但其程序文件丢失，因此 Gnyida 无法清除此帐户的密码。再次安装 Gnyida，然后将其卸载。
