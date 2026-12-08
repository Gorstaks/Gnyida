; Gnyida installer messages: Français. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Français
LanguageID=$040c
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Rotateur de mot de passe (facultatif)
AutoRotateTask=Gardez le mot de passe de ce compte secret, même vis-à-vis de vous. Lorsque le PC démarre, le mot de passe est effacé, vous vous connectez donc sans mot de passe. Dès que vous vous connectez, Gnyida le remplace par un mot de passe aléatoire, puis toutes les 10 minutes lorsque vous êtes connecté. Ainsi, le mot de passe vide ne fonctionne qu'une seule fois par démarrage et un mot de passe volé cesse de fonctionner en quelques minutes. Avant d'activer cette fonctionnalité : les mots de passe enregistrés dans votre navigateur et dans Windows peuvent être perdus, les fichiers que vous avez chiffrés avec Windows peuvent devenir illisibles, après avoir verrouillé l'écran, vous devrez peut-être redémarrer le PC pour y revenir, et les applications ou tâches planifiées qui utilisent ce mot de passe cesseront de fonctionner. Laissez cette option désactivée, sauf si vous en êtes sûr.
ScriptKiddieShieldGroup=Blocage de script (facultatif)
ScriptKiddieShieldTask=Activez Script Kiddie Shield. Il bloque l'exécution de scripts de toutes sortes : fichiers batch, PowerShell, VBScript, Python, Node et similaires en dehors de Windows et Program Files, hôtes de script tels que wscript et mshta, et macros Office. Windows Script Host est désactivé, PowerShell exécute les scripts signés uniquement dans Constrained Language Mode et les fichiers de script s'ouvrent dans une visionneuse en lecture seule au lieu de s'exécuter. Ceci est délibérément strict et interrompt les scripts et les outils de développement exécutés depuis l'extérieur de Program Files.
ScriptKiddieShieldAuditTask=Journaliser uniquement : enregistrez ce qui serait bloqué sans l'arrêter (la politique est toujours appliquée). Utilisez-le d'abord pendant quelques jours si vous n'êtes pas sûr.
ScriptKiddieShieldNotEnabled=Gnyida est installé, mais Script Kiddie Shield n'a pas pu être activé (code de sortie %1). Les détails sont dans %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Script Kiddie Shield n'a pas pu être supprimé, la désinstallation a donc été annulée. Sa politique de script resterait autrement en place sans le programme qui la gère.
StatusStarting=À partir de Gnyida...
ExploitShieldStartFailed=Le programme d'installation n'a pas pu activer la protection automatique contre les exploits.
ExploitShieldScheduleFailed=Le programme d'installation n'a pas pu planifier la protection automatique contre les exploits. Les détails se trouvent dans le journal d'audit ExploitShield.
AutoRotateNotEnabled=Gnyida est installé, mais le rotateur de mot de passe n'a pas pu être activé.%n%nDétails : %1
DotNetRequired=Gnyida a besoin de .NET Framework 4.8.%n%nOui : ouvrez la page de téléchargement de Microsoft%nNon : annuler la configuration
DotNetRunAgain=Après avoir installé .NET Framework 4.8, exécutez à nouveau le programme d'installation de Gnyida.
UpgradeStopFailed=Gnyida n'a pas pu être arrêté pour la mise à niveau. Redémarrez le PC et exécutez à nouveau le programme d'installation. Si cela ne résout pas le problème, veuillez signaler le problème et inclure le journal d'installation.
UpgradeExploitShieldStopFailed=Le programme d'installation n'a pas pu arrêter la protection automatique contre les exploits avant la mise à niveau.
UpgradeExploitShieldScheduleFailed=Le programme d'installation n'a pas pu supprimer l'ancienne planification de protection contre les exploits avant la mise à niveau.
InstallDirNotProtected=Gnyida doit être installé sous Program Files, car il s'exécute avec tous les droits système à partir de son dossier d'installation. Il est actuellement installé dans %1, qui n'est pas protégé. Désinstallez-le, puis réexécutez l'installation.
UninstallExploitShieldStopFailed=Gnyida ExploitShield n'a pas pu être arrêté, la désinstallation a donc été annulée.
UninstallExploitShieldScheduleFailed=La planification Gnyida ExploitShield n'a pas pu être supprimée, la désinstallation a donc été annulée.
AutoRotateUninstallBlankFailed=La désinstallation a été arrêtée afin que vous ne soyez pas bloqué. Gnyida n'a pas pu effacer le mot de passe de ce compte, et la suppression du rotateur de mot de passe maintenant pourrait laisser le compte avec un mot de passe que personne ne connaît.%n%nDétails : %1%n%nRésolvez le problème, puis désinstallez à nouveau.
AutoRotateUninstallExeMissing=La désinstallation a été arrêtée afin que vous ne soyez pas bloqué. Le rotateur de mot de passe est toujours programmé, mais son fichier programme est manquant. Gnyida ne peut donc pas effacer le mot de passe de ce compte. Installez à nouveau Gnyida, puis désinstallez-le.
