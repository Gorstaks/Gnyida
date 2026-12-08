; Gnyida installer messages: Português (Brasil). Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Português (Brasil)
LanguageID=$0416
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Rotador de senha (opcional)
AutoRotateTask=Mantenha a senha desta conta em segredo, até mesmo para você. Quando o PC é iniciado, a senha é apagada, então você faz login sem ela. No momento em que você faz login, Gnyida a altera para uma senha aleatória e novamente a cada 10 minutos enquanto você estiver conectado, de modo que a senha vazia funcione apenas uma vez por inicialização e uma senha roubada pare de funcionar em poucos minutos. Antes de ativar: as senhas salvas no seu navegador e no Windows podem ser perdidas, os arquivos criptografados com o Windows podem ficar ilegíveis, depois de bloquear a tela, pode ser necessário reiniciar o PC para voltar, e os aplicativos ou tarefas agendadas que usam essa senha deixarão de funcionar. Deixe isso desativado, a menos que tenha certeza.
ScriptKiddieShieldGroup=Bloqueio de script (opcional)
ScriptKiddieShieldTask=Ative Script Kiddie Shield. Ele bloqueia a execução de scripts de todos os tipos: arquivos em lote, PowerShell, VBScript, Python, Node e similares fora do Windows e Program Files, hosts de script como wscript e mshta e macros do Office. Windows Script Host está desativado, o PowerShell executa scripts assinados somente em Constrained Language Mode e os arquivos de script são abertos em um visualizador somente leitura em vez de serem executados. Isso é deliberadamente rigoroso e quebra scripts e ferramentas de desenvolvedor executados fora do Program Files.
ScriptKiddieShieldAuditTask=Somente log: registre o que seria bloqueado sem interrompê-lo (a política ainda é aplicada). Use isso por alguns dias primeiro se não tiver certeza.
ScriptKiddieShieldNotEnabled=Gnyida está instalado, mas Script Kiddie Shield não pôde ser ativado (código de saída %1). Os detalhes estão em %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Script Kiddie Shield não pôde ser removido, então a desinstalação foi cancelada. Caso contrário, sua política de script permaneceria em vigor sem o programa que a gerencia.
StatusStarting=Iniciando Gnyida...
ExploitShieldStartFailed=A instalação não pôde ativar a proteção automática contra exploração.
ExploitShieldScheduleFailed=A instalação não pôde agendar a proteção automática contra exploração. Os detalhes estão no registro de auditoria ExploitShield.
AutoRotateNotEnabled=Gnyida está instalado, mas não foi possível ativar o alternador de senha.%n%nDetalhes: %1
DotNetRequired=Gnyida precisa de .NET Framework 4.8.%n%nSim: abra a página de download da Microsoft%nNão: cancelar configuração
DotNetRunAgain=Após instalar o .NET Framework 4.8, execute a configuração do Gnyida novamente.
UpgradeStopFailed=Gnyida não pôde ser interrompido para o upgrade. Reinicie o PC e execute a configuração novamente. Se isso não ajudar, relate o problema e inclua o log de configuração.
UpgradeExploitShieldStopFailed=A instalação não pôde interromper a proteção automática contra exploração antes da atualização.
UpgradeExploitShieldScheduleFailed=A instalação não conseguiu remover o antigo agendamento de proteção contra exploração antes da atualização.
InstallDirNotProtected=Gnyida deve ser instalado em Program Files porque ele é executado com direitos totais de sistema a partir de sua pasta de instalação. Atualmente está instalado em %1, que não está protegido. Desinstale-o e execute a configuração novamente.
UninstallExploitShieldStopFailed=Gnyida ExploitShield não pôde ser interrompido, então a desinstalação foi cancelada.
UninstallExploitShieldScheduleFailed=A programação Gnyida ExploitShield não pôde ser removida, portanto a desinstalação foi cancelada.
AutoRotateUninstallBlankFailed=A desinstalação foi interrompida para que você não fique bloqueado. Gnyida não conseguiu limpar a senha desta conta, e remover o alternador de senha agora pode deixar a conta com uma senha que ninguém conhece.%n%nDetalhes: %1%n%nCorrija o problema e desinstale novamente.
AutoRotateUninstallExeMissing=A desinstalação foi interrompida para que você não fique bloqueado. O rotador de senha ainda está programado, mas seu arquivo de programa está faltando, então Gnyida não pode limpar a senha desta conta. Instale Gnyida novamente e desinstale-o.
