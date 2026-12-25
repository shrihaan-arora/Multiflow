# Sprint 16 · Owner checklist

## LAN with unmetered Wi-Fi

The first two XCTest commands are optional repeats of owner-verified checks. The third is the new bounded upload. Approve the expected XCTest Keychain prompt once if macOS requests it. No credentials belong in a command.

```sh
cd /Users/SHREEHANARORA/dev/programs/MultiFlow
route -n get 192.168.86.23
MULTIFLOW_LIVE_LAN=1 swift test --package-path Packages/MultiflowCore --filter BallisticTests.testLiveDashboard
MULTIFLOW_LIVE_LAN=1 swift test --package-path Packages/MultiflowCore --filter BallisticTests.testLiveLAN
MULTIFLOW_LAN_UPLOAD=1 swift test --package-path Packages/MultiflowCore --filter ReadinessTests.testLiveLANUpload
open Multiflow.xcodeproj
```

1. Run Multiflow on My Mac. Select Ballistic → Profiles → Ballistic LAN → Test. The app can have a separate Keychain authorization. Verify a successful test and disconnection. Connect, wait through two 10-second heartbeats, then Disconnect.
2. Choose Wi-Fi, 5 s, 1 MiB and Run. Confirm positive unique upload bytes and no dual verification. Repeat with Cancel. Compare server session expiry after disconnect.
3. Leave the page open for at least 30 seconds. Verify new chart points and the unmetered Internet indicator. Disable visible checks in Settings for passive-only use. Disk capacity requires the optional [Dell card](SPRINT15_OWNER_ACTIONS.md).
4. For passive USB detection, connect a trusted iPhone with Personal Hotspot enabled. Observe the dynamically named adapter, address families and scoped defaults, then unplug and reattach. Do not select Probe (Opt-In) or approve a cellular run for this check. Avoid assuming the same interface name on return.

## Read-only inventory

On the Mac, repeat before and after the topology changes.

```sh
networksetup -listallhardwareports
ifconfig -a
netstat -rn -f inet
netstat -rn -f inet6
```

On the existing Dell console, inspect without changing the running service.

```sh
ip -br address
ip -6 addr show scope global
ip -6 route show default
ip -4 route show default
ss -lun 'sport = :5895'
```

Keep raw addresses private. Follow the [external readiness sequence](SPRINT16_NETWORK_READINESS.md) before considering any independently authorized cellular trial. The current private profile cannot qualify for Wi-Fi + iPhone USB. Do not enable VPN routing.
