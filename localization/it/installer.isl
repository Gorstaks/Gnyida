; Gnyida installer messages: Italiano. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=Italiano
LanguageID=$0410
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=Rotatore di password (opzionale)
AutoRotateTask=Mantieni segreta la password di questo account, anche a te. All'avvio del PC, la password viene cancellata, quindi accedi senza averla. Nel momento in cui accedi, Gnyida la modifica in una password casuale e di nuovo ogni 10 minuti mentre sei connesso, quindi la password vuota funziona solo una volta all'avvio e una password rubata smette di funzionare in pochi minuti. Prima di attivare questa opzione: le password salvate nel browser e in Windows potrebbero andare perse, i file crittografati con Windows potrebbero diventare illeggibili, dopo aver bloccato lo schermo potrebbe essere necessario riavviare il PC per rientrare e le app o le attività pianificate che utilizzano questa password smetteranno di funzionare. Lascialo fuori a meno che tu non sia sicuro.
ScriptKiddieShieldGroup=Blocco degli script (facoltativo)
ScriptKiddieShieldTask=Accendi Script Kiddie Shield. Blocca l'esecuzione di script di ogni tipo: file batch, PowerShell, VBScript, Python, Node e simili all'esterno di Windows e Program Files, host di script come wscript e mshta e macro di Office. Windows Script Host è disattivato, PowerShell esegue gli script firmati solo in Constrained Language Mode e i file di script si aprono in un visualizzatore di sola lettura invece di essere eseguiti. Questo è deliberatamente rigido e interrompe gli script e gli strumenti di sviluppo eseguiti dall'esterno di Program Files.
ScriptKiddieShieldAuditTask=Solo registro: registra ciò che verrebbe bloccato senza interromperlo (la policy viene comunque applicata). Usalo prima per alcuni giorni se non sei sicuro.
ScriptKiddieShieldNotEnabled=Gnyida è installato, ma non è stato possibile attivare Script Kiddie Shield (codice di uscita %1). I dettagli sono in %ProgramData%\ScriptKiddieShield\shield.log.
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Impossibile rimuovere Script Kiddie Shield, quindi la disinstallazione è stata annullata. Altrimenti la sua politica di script rimarrebbe in vigore senza il programma che la gestisce.
StatusStarting=A partire da Gnyida...
ExploitShieldStartFailed=Impossibile attivare la protezione automatica dagli exploit.
ExploitShieldScheduleFailed=Il programma di installazione non è riuscito a pianificare la protezione automatica dagli exploit. I dettagli si trovano nel registro di controllo ExploitShield.
AutoRotateNotEnabled=Gnyida è installato, ma non è stato possibile attivare il rotatore della password.%n%nDettagli: %1
DotNetRequired=Gnyida ha bisogno di .NET Framework 4.8.%n%nSì: apri la pagina di download di Microsoft%nNo: annulla la configurazione
DotNetRunAgain=Dopo aver installato .NET Framework 4.8, esegui nuovamente la configurazione di Gnyida.
UpgradeStopFailed=Impossibile arrestare Gnyida per l'aggiornamento. Riavviare il PC ed eseguire nuovamente la configurazione. Se il problema persiste, segnala il problema e includi il registro di configurazione.
UpgradeExploitShieldStopFailed=Il programma di installazione non è riuscito a interrompere la protezione automatica dagli exploit prima dell'aggiornamento.
UpgradeExploitShieldScheduleFailed=Il programma di installazione non è riuscito a rimuovere la vecchia pianificazione della protezione dagli exploit prima dell'aggiornamento.
InstallDirNotProtected=Gnyida deve essere installato in Program Files, poiché viene eseguito con diritti di sistema completi dalla sua cartella di installazione. Attualmente è installato in %1, che non è protetto. Disinstallarlo, quindi eseguire nuovamente l'installazione.
UninstallExploitShieldStopFailed=Impossibile arrestare Gnyida ExploitShield, pertanto la disinstallazione è stata annullata.
UninstallExploitShieldScheduleFailed=Impossibile rimuovere la pianificazione Gnyida ExploitShield, quindi la disinstallazione è stata annullata.
AutoRotateUninstallBlankFailed=La disinstallazione è stata interrotta in modo da non rimanere bloccato. Gnyida non è riuscito a cancellare la password di questo account e rimuovendo ora il commutatore di password l'account potrebbe rimanere con una password che nessuno conosce.%n%nDettagli: %1%n%nRisolvi il problema, quindi disinstalla di nuovo.
AutoRotateUninstallExeMissing=La disinstallazione è stata interrotta in modo da non rimanere bloccato. Il rotatore di password è ancora pianificato, ma il suo file di programma è mancante, quindi Gnyida non può cancellare la password di questo account. Installa nuovamente Gnyida, quindi disinstallalo.
