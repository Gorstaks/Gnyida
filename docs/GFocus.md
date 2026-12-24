# GFocus

GFocus is Gnyida's firewall. It is always on and has no tray item or opt-in. Everything is blocked, inbound and outbound, for every session and every account including Windows services, except:

- loopback traffic that never leaves the PC (the dashboard runs on localhost);
- the allowlist;
- what a program learns while you keep it visible (see below).

## Allowlist

The allowlist is `%ProgramData%\Gnyida\gfocus-allow.txt`. Edit it on the dashboard **Firewall** page. Saving asks for Windows administrator approval; the service then writes the file. Only SYSTEM can write it, Administrators and interactive users can read it. A file with an untrusted owner or ACL is ignored, which allows nothing. One entry per line, `#` starts a comment:

| Entry | Allows |
|---|---|
| `gnyida` | `Gnyida.Service.exe` and `Gnyida.Agent.exe` in the install folder, inbound and outbound |
| `dhcp` | DHCP client UDP 68↔67 and 546↔547 |
| `dns` | outbound TCP and UDP port 53 to the DNS servers of active adapters (up to 16) |
| `store` | Outbound TCP 443 for Microsoft.WindowsStore and Microsoft.StorePurchaseApp package SIDs, plus system svchost.exe tokens containing InstallService, ClipSVC or LicenseManager service SIDs. This allows any destination on that port for matching identities, including shared service hosts. |
| `ncsi` | outbound TCP port 80 for the system svchost.exe with the NlaSvc or netprofm service SID, so Windows can check internet connectivity. This covers any HTTP destination for matching tokens, including shared service hosts |
| `ipv6` | ICMPv6 router and neighbor discovery and redirect (types 133-137). IPv6 does not work without it |
| `C:\full\path\app.exe` | that program, inbound and outbound, for every user |

New files include `gnyida`, `dhcp`, `dns`, `ncsi` and `store`. Existing files keep their settings. After upgrading, add `store` on its own line on the Firewall page and save with administrator approval. Reopen Microsoft Store. This covers catalog and licensing connections. While a verified Store window is in its 30-second learning window, GFocus also allows system svchost.exe under that logon to connect to the resolved IPs of displaycatalog.mp.microsoft.com on TCP 443. A fresh Store install (`wsreset -i`) has no Store window, so a running System32 `wsreset.exe` also activates these temporary permits under its own interactive logon; a same-named binary anywhere else never qualifies. IPs may be shared across sites. DNS answers expire after 60 seconds. Only the system service host with the Delivery Optimization service SID gets temporary TCP 80/443 for CDN downloads. Other jobs using that service may also transfer during this window. Close the Store or remove `store` to revoke these temporary permits. No inbound, peer-sharing or Windows Update exception is added. If apps report that Windows is offline, add `ncsi` on its own line and keep `dns` enabled. Removing `gnyida` blocks Gnyida itself. A program path is matched by full path, so a same-named copy elsewhere is not allowed. Only list programs in folders standard users cannot write to. A program in a user-writable folder can be replaced. Up to 256 programs. Changes apply within a few seconds. Programs that do not exist yet are skipped until they do.

The service writes the allowlist as persistent Windows Filtering Platform (WFP) filters in a private sublayer with the highest weight. They stay in force at boot, while the service is stopped and after a crash. The block filters clear the action right, so no lower sublayer can override them, including Windows Firewall IPsec "override block rules" and hard permits from other products. A product that installs its own sublayer at the same highest weight is not prevented. If the filters or the sublayer are deleted, the service reinstalls them within about 2 seconds.

## Visible window learning

The Agent in each desktop session reports, without a window or tray item:

- an exposed foreground window immediately, or another window that stays exposed on any monitor for three seconds (49 sample points, no screenshots, no titles). For windows hosted by the system ApplicationFrameHost.exe, a sample must hit the app's own content. Each window has its own timer. A hidden, covered or minimized window, a process identity change or a sampling gap over two seconds resets the wait.
- a primary mouse press followed within two seconds by a changed HTTP(S) address in the same foreground browser window. Only recognized toolbar address bars count; URLs are hashed and never saved;
- a click on a large image or a recognized playback button (Windows UI Automation).

Reports go over the signed service pipe. The service accepts them only from the installed `Gnyida.Agent.exe` and only about processes in that Agent's session. It re-reads each process (PID, creation time, image path) before acting. Session 0 processes are never admitted.

An admitted program may connect anywhere for 30 seconds after each report. The Agent renews admission about every ten seconds while the window stays exposed, even without keyboard focus. Endpoints it reaches (IP, port, protocol, seen by a kernel network ETW session) stay allowed for that image and logon until the process exits. A browser navigation click reopens the 30 seconds; a media click opens 30 seconds on port 443 only. Every live descendant inherits access through a chain of strictly older parents in the same session and logon, regardless of folder, executable or publisher. Windows filters match executable path and logon, so other instances of a permitted image in that logon share access. At most 2,048 learned endpoints are kept, all in memory, dropped when the process exits. These permits are dynamic: they vanish when the service stops, which leaves the allowlist in force.

Limits: a launcher or shell can grant network access to a broad process tree, including unsigned helpers. Parent relationships alone do not authenticate the launcher. Any program that exposes a sampled point for three seconds qualifies even if you did not mean to allow it. Keyboard navigation, unsupported browsers and custom players may be missed. A tab switch or scripted address change can look like navigation. New CDN addresses after the window closes are blocked. Other instances of the same image in the same logon share learned endpoints. Injected code, an administrator or traffic over allowed DNS can defeat the isolation.

## Windows Firewall and other sources

GFocus is the only source of exceptions. About every 15 seconds, and when firewall policy changes:

- every Windows Firewall rule in the local store is deleted, inbound and outbound, except Gnyida's own block rules and the inbound rules the allowlist needs (Windows Firewall still blocks inbound by default, so DHCP, ICMPv6 and allowlisted programs get matching `Gnyida-GFocus-*` allow rules);
- every rule in the local Group Policy store is deleted except Gnyida's own blocks;
- every IPsec connection security and main mode rule in both local stores is deleted;
- Windows Firewall profiles are kept on with inbound Block. Outbound stays Allow in Windows Firewall because a Windows Firewall block would override the allowlist; the outbound block is GFocus.

Domain Group Policy and MDM rules cannot be removed from the PC; the GFocus block overrides them and remaining inbound exceptions are reported. Legacy `netsh ipsec static` policies are not removed; the GFocus block overrides them.

Every 5 seconds Gnyida restores the Windows default start type of BFE, Windows Defender Firewall (MpsSvc), its driver (mpsdrv), RpcSs, RpcEptMapper, DcomLaunch, NlaSvc, Dhcp, Dnscache and Winmgmt, and starts any that are stopped. Every repair is logged.

## Uninstall

Uninstall removes the GFocus filters and sublayer and resets Windows Firewall to the Windows default policy and rules. If managed cleanup fails, the fallback also runs a hash-checked copy of installer/Recover-GFocus.ps1. After an older uninstall, run that script from a trusted source tree in elevated Windows PowerShell. It removes only the reserved GFocus filter keys and sublayer. It does not reset unrelated firewall rules or change DNS.

## What breaks unless allowed

Windows Update, Defender signature updates, time sync, Microsoft Store without `store`, OneDrive and every other background service; remote desktop and remote administration; VPN clients; IPv6 without `ipv6`; local network discovery and file sharing.

## Verification in a disposable Windows VM

1. Use a snapshot and a local console. Install. Check that only DHCP, DNS, loopback and Gnyida reach the network, that an inbound test listener is unreachable, and that `wf.msc` shows only `Gnyida*` rules.
2. Expose a background test client for one second without focus and confirm it stays blocked. Bring it to the foreground and check that it and its child and grandchild connect on the next sample. Hide it. Compare fresh connections to learned and new addresses 25 and 35 seconds later. Repeat with a browser link, a background tab, a media embed and a UDP game.
3. Add a program on the Firewall page; it connects without focus. Remove `dhcp`, renew the lease; it must fail. Add a Windows Firewall allow rule and an IPsec rule; both disappear within about 15 seconds.
4. Stop and disable MpsSvc, BFE and Winmgmt as administrator; each is restored within 5 seconds. Delete the GFocus sublayer filters with a WFP tool; they return.
5. Stop the Gnyida service and reboot; the allowlist still applies and nothing else connects. Uninstall; Windows Firewall is back to defaults and the network is open.
