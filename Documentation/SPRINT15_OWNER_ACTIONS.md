# Sprint 15 · Owner actions

## Verify GUI authentication

Owner completed both XCTest checks successfully. The commands below are optional repeats. Test GUI access separately using the app steps below.

With Ballistic reachable over unmetered Wi-Fi, run from the Mac checkout. The first test reads the existing tunnel. The second uses the fixed LAN profile and the Keychain item. Allow the expected runner once if macOS prompts. No key export or password in the shell is necessary.

```sh
cd /Users/SHREEHANARORA/dev/programs/MultiFlow
MULTIFLOW_LIVE_LAN=1 swift test --package-path Packages/MultiflowCore --filter BallisticTests.testLiveDashboard
MULTIFLOW_LIVE_LAN=1 swift test --package-path Packages/MultiflowCore --filter BallisticTests.testLiveLAN
open Multiflow.xcodeproj
```

Run Multiflow on My Mac. Select Ballistic → Profiles → Ballistic LAN. Test should report a successful check followed by disconnection. Connect should show authenticated Wi-Fi and RTT. Wait through two heartbeats and select Disconnect. The app and XCTest can receive separate Keychain prompts. If monitoring is offline, restore the existing SSH forward and check it with the following command.

```sh
curl --noproxy '*' --max-time 6 -fsS http://127.0.0.1:8765/ | grep -o '<h1>Ballistic</h1>'
```

## Optional Dell dashboard change

The observed page supplies used percent and free GiB. Reserved blocks and rounding make total capacity ambiguous. No new endpoint is required. This is a proposed Python renderer addition for the Dell workspace. Use the same filesystem sample as the existing disk cards. The renderer source and deployment unit were unavailable here.

```python
def capacity_card(total_bytes):
    if not isinstance(total_bytes, int) or total_bytes <= 0:
        return '<article class="muted">Capacity GiB<b>Unavailable</b></article>'
    return f'<article class="">Capacity GiB<b>{total_bytes / (1 << 30):.1f}</b></article>'

assert capacity_card(99_321_118_720) == '<article class="">Capacity GiB<b>92.5</b></article>'
assert "Unavailable" in capacity_card(None)
assert "Unavailable" in capacity_card(0)
```

Append the returned card after Free GiB, passing the existing disk usage sample's total bytes (for shutil.disk_usage, use usage.total). Keep all current cards. Put the assertions in the monitoring tests. On a staging checkout run `python3 -m unittest discover` and the existing dashboard suite. Preview the HTML against the monitored filesystem. Deploy only the dashboard through its existing release procedure after review. Restore the previous renderer to roll back. No UDP relay change is required. Verify from the Mac with the existing tunnel.

```sh
curl --noproxy '*' --max-time 6 -fsS http://127.0.0.1:8765/ | grep -o 'Capacity GiB<b>[^<]*'
```
