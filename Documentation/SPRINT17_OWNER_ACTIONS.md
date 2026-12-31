# Consolidated owner actions

## Pending production LAN verification

On unmetered Wi-Fi at the Ballistic LAN, run the following from the Mac. Confirm the route uses Wi-Fi. Approve only the expected XCTest Keychain request once if prompted. This run is capped at 1 MiB and five seconds after credential retrieval.

```sh
cd /Users/SHREEHANARORA/dev/programs/MultiFlow
route -n get 192.168.86.23
MULTIFLOW_LAN_UPLOAD=1 swift test --package-path Packages/MultiflowCore --filter ReadinessTests.testLiveLANUpload
open Multiflow.xcodeproj
```

Run Multiflow on My Mac. Open Ballistic, select Ballistic LAN and choose Test. Verify the app's separate Keychain access, Connect, two heartbeats and Disconnect. Run Wi-Fi Upload with the smallest limit. A green monitor or a server-wide session count is insufficient.

Production was left untouched. Expect an older relay to decline MFD1. No production installation is required to reproduce the new transfer tests. Do not replace the installed relay or reuse its credentials for localhost testing.

## Optional local reproduction

```sh
cd /Users/SHREEHANARORA/dev/programs/MultiFlow
(cd Relay/multiflow-relay && cargo test --offline && cargo build --release --offline)
swift test --package-path Packages/MultiflowCore
MULTIFLOW_EXTENDED_LOOPBACK=1 swift test -c release --package-path Packages/MultiflowCore --filter 'LinuxRelayInteropTests.testRustBidirectionalTrials|DownloadTests'
xcodebuild -scheme Multiflow -configuration Debug build
xcodebuild -scheme Multiflow -destination 'platform=macOS' test
```

The extended test uses up to 16 MiB per trial on loopback. The Xcode packet tests have a separate dependency on the existing sibling development packet-lab binary. The new Swift package tests use the Rust binary in this checkout.

## Physical prerequisites

1. Read Google Home's existing WAN and IPv6 status without changing it. Check whether a usable delegated prefix exists. If a direct Jio connection becomes available, separately authorize a wired comparison. No cable purchase is required for continued development.
2. For read-only inspection on the Dell, use the existing trusted identity and a known host entry. Stop if verification fails.

```sh
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ClearAllForwardings=yes -i ~/.ssh/multiflow_vm shrihaan@192.168.86.23 'ip -6 addr show scope global; ip -6 route show default; ip -4 route show default; cat /sys/class/net/enp19s0/speed /sys/class/net/enp19s0/duplex; ss -lun "sport = :5895"'
```

3. A future physical download run requires a separately approved development host with MFD1 and its own trusted profile. The current app uses the fixed Ballistic identity. Verify independent ingress and return paths before considering a cellular trial. USB detection can be checked passively. Live USB transfers require separate explicit consent and a data budget.
4. Keep system routing disabled. Sprint 18 should first add separate development identity selection and verify a staged LAN endpoint, then compare independent uplinks only if reachability and consent are available.
