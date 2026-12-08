; Gnyida installer messages: 日本語. Machine-translated from ..\en\installer.isl by
; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.
[LangOptions]
LanguageName=日本語
LanguageID=$0411
LanguageCodePage=0
[CustomMessages]
AutoRotateGroup=パスワードローテーター (オプション)
AutoRotateTask=このアカウントのパスワードは、たとえあなたに対してであっても秘密にしてください。 PC の起動時にパスワードがクリアされるため、パスワードなしでサインインします。ログインすると、Gnyida はパスワードをランダムなパスワードに変更し、ログイン中は 10 分ごとに変更します。そのため、空のパスワードは起動ごとに 1 回だけ機能し、盗まれたパスワードは数分以内に機能しなくなります。これをオンにする前に: ブラウザーと Windows に保存されているパスワードが失われる可能性があり、Windows で暗号化したファイルが読めなくなる可能性があり、画面をロックした後、元に戻すには PC の再起動が必要になる場合があり、このパスワードを使用するアプリやスケジュールされたタスクは動作しなくなります。確信がない限り、これはオフのままにしてください。
ScriptKiddieShieldGroup=スクリプトのブロック (オプション)
ScriptKiddieShieldTask=Script Kiddie Shield をオンにします。 Windows および Program Files 以外のバッチ ファイル、PowerShell、VBScript、Python、Node および同様のもの、wscript や mshta などのスクリプト ホスト、Office マクロなど、あらゆる種類のスクリプトの実行をブロックします。 Windows Script Host がオフになり、PowerShell は署名付きスクリプトを Constrained Language Mode でのみ実行し、スクリプト ファイルは実行されずに読み取り専用ビューアで開かれます。これは意図的に厳密であり、Program Files の外部から実行されるスクリプトや開発者ツールを破壊します。
ScriptKiddieShieldAuditTask=ログのみ: ブロックされる内容を停止せずに記録します (ポリシーは引き続き適用されます)。よくわからない場合は、最初に数日間これを使用してください。
ScriptKiddieShieldNotEnabled=Gnyida はインストールされていますが、Script Kiddie Shield をオンにできませんでした (終了コード %1)。詳細は %ProgramData%\ScriptKiddieShield\shield.log. にあります
ScriptKiddieShieldNotRemoved=Gnyida is installed, but Script Kiddie Shield couldn't be turned off (exit code %1). Run "ScriptKiddieShield.exe uninstall" from the Gnyida folder as administrator.
UninstallScriptKiddieShieldFailed=Script Kiddie Shield を削除できなかったため、アンインストールはキャンセルされました。そうでなければ、そのスクリプト ポリシーは、それを管理するプログラムなしでそのまま残ります。
StatusStarting=Gnyida を開始しています...
ExploitShieldStartFailed=セットアップは自動エクスプロイト保護を有効にできませんでした。
ExploitShieldScheduleFailed=セットアップは自動エクスプロイト保護をスケジュールできませんでした。詳細は、ExploitShield 監査ログに記載されています。
AutoRotateNotEnabled=Gnyida はインストールされていますが、パスワード ローテーターをオンにできませんでした。%n%n詳細: %1
DotNetRequired=Gnyida には .NET Framework 4.8 が必要です。%n%nはい: Microsoft のダウンロード ページを開きます%nいいえ: セットアップをキャンセルします
DotNetRunAgain=.NET Framework 4.8 をインストールした後、Gnyida セットアップを再度実行します。
UpgradeStopFailed=アップグレードのために Gnyida を停止できませんでした。 PC を再起動し、セットアップを再度実行します。それでも問題が解決しない場合は、セットアップ ログを含めて問題を報告してください。
UpgradeExploitShieldStopFailed=セットアップは、アップグレード前に自動エクスプロイト保護を停止できませんでした。
UpgradeExploitShieldScheduleFailed=セットアップは、アップグレード前に古いエクスプロイト保護スケジュールを削除できませんでした。
InstallDirNotProtected=Gnyida は、インストール フォルダーから完全なシステム権限で実行されるため、Program Files にインストールする必要があります。現在、%1 にインストールされていますが、保護されていません。アンインストールしてから、セットアップを再度実行してください。
UninstallExploitShieldStopFailed=Gnyida ExploitShield を停止できなかったため、アンインストールはキャンセルされました。
UninstallExploitShieldScheduleFailed=Gnyida ExploitShield スケジュールを削除できなかったため、アンインストールはキャンセルされました。
AutoRotateUninstallBlankFailed=ロックアウトされないように、アンインストールは停止されました。 Gnyida はこのアカウントのパスワードをクリアできませんでした。パスワード ローテーターを削除すると、アカウントには誰も知らないパスワードが残る可能性があります。%n%n詳細: %1%n%n問題を修正してから、再度アンインストールしてください。
AutoRotateUninstallExeMissing=ロックアウトされないように、アンインストールは停止されました。パスワード ローテーターはまだスケジュールされていますが、そのプログラム ファイルが見つからないため、Gnyida はこのアカウントのパスワードをクリアできません。 Gnyida を再度インストールしてから、アンインストールします。
