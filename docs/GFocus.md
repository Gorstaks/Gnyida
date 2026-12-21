# GFocus (experimental)

Open GFocus from the Gnyida tray. Its read-only list samples established TCP endpoints in this desktop session every two seconds. Browsers only filters by process name and is saved locally. This view does not authorize connections.

## Optional restrictions

Use a local console. Start experimental restrictions opens the separately packaged x64 guard. Approve elevation using the same account and read the machine-wide warning. The elevated window lists eligible images. Close it to release the dynamic filters. The guard does not change Windows Firewall defaults or start at boot.

While active, its private Windows Filtering Platform sublayer applies to IPv4 and IPv6 across sessions.

- Permit DHCP client UDP 68 to server 67 and 546 to 547, including the reverse direction.
- Permit outbound TCP and UDP port 53 to DNS server addresses on active adapters. These rules match endpoints, not payloads. DNS can carry unwanted data.
- The first exposed window of a live process starts one 30-second learning period, even when unfocused. The guard checks 25 sample points, without screenshots, and skips minimized, cloaked and completely covered windows. Small visible slivers may be missed. Windows that appear briefly may qualify even if nobody notices them. Restoring a window does not extend learning. Learned endpoints survive minimization until process exit. A direct child in the same directory with the same verified publisher name can share the learning period. Process identity includes creation time.
- A primary mouse press followed within two seconds by a changed HTTP(S) address in the same foreground browser window can start another 30 seconds. Only recognized toolbar controls qualify. The guard compares transient URL fingerprints, ignores fragments, and skips focused text editors. It does not save URLs. A tab switch, redirect following a click or scripted address change can look like navigation. Keyboard navigation, rapid clicks, hidden address bars, unsupported browsers and links blocked before the address updates can be missed.
- The guard samples about every 750 ms plus processing time. During learning the whole eligible image can make outbound connections. A separate kernel network ETW session observes TCP connection attempts and UDP sends. After learning, only recorded IP, port and protocol combinations remain eligible for that image and logon until process exit. The guard keeps up to 2,048 process-endpoint entries in memory. Trace delays, lost events and new CDN addresses may break connectivity. There is no claim of domain isolation or automatic attribution of traffic to a tab.
- A detected click on a large image or recognized playback control in the visible, publisher-verified Discord desktop app opens a separate 30-second TCP and UDP port 443 window. It does not grant permanent access to media hosts. Windows accessibility controls vary with client version and language. Small previews, keyboard activation, third-party players and media using other ports may fail. A large unrelated image may be classified as media.
- Block other outbound authorizations and unsolicited inbound authorizations. Windows tracks replies. Independent blocks from other providers still apply.

No exceptions are added for updates, VPNs, remote administration or local proxies. Background connectivity can break. The app filter matches an executable path and logon SID. Other instances of the same image in that logon share access. A process gaining focus, injected code, an attacker with administrator rights, or traffic using allowed DNS can defeat the intended isolation. Do not rely on this as containment for an already compromised host.

The window must stay running. A refresh error attempts to replace application permissions with just the baseline. Closing the guard or a fatal error releases its dynamic filters. An existing connection may require reauthorization before its behavior changes. No files are moved and no apps are killed.

## Pre-release verification in a disposable Windows VM

1. Use a snapshot, local console and an isolated dual-stack test network with a second host. Establish a baseline with known reachable services and an inbound test listener. Verify both IP families.
2. Start the guard. Verify DHCP renewal and DNS against configured servers. Check a background client in a different logon cannot reach the test host, including over UDP and TCP. Check unsolicited inbound attempts are denied.
3. Bring the test client forward and verify new connections and their replies. Keep focus and compare fresh connections to learned and previously unused addresses after 25 and 35 seconds. Check existing flows separately. Verify a same-publisher direct helper and an unrelated process. Repeat with a visible browser link, a background tab and a game using UDP.
4. Open Discord, wait more than 30 seconds, then try a new embedded image and video. Check that recognized clicks only renew port 443 eligibility and ordinary chat clicks leave the deadline unchanged.
5. Close the guard and verify the original connectivity returns. Repeat after a guard crash, network change, logoff and VPN reconnect. Check that persistent firewall settings are unchanged.
