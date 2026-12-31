# Multiflow Sprint 17 — Independent Remote Audit (Sanitized)

- **Date:** 2026-12-31
- **Mode:** Strictly read-only inspection (no installs, service restarts, route/firewall edits, or reboots).
- **Target:** Dell Inspiron N5010 (`ballistic`), Ubuntu Server `26.04.1 LTS (Resolute Raccoon)`, kernel `7.0.0-56-generic`, `<RELAY_LAN_IP>` via `ssh -i <SSH_KEY_PATH> <SSH_USER>@<RELAY_LAN_IP>`.
- **Deployment Status:** **In progress.** Unattended remote reachability and Internet bonding are **not yet verified**.

## Summary Matrix

| Area | Classification | Evidence | Recommended Remediation |
| --- | --- | --- | --- |
| `multiflow-relay.service` crash loop | **CRITICAL** | `activating (auto-restart)`, exit status `101`: `AddrNotAvailable` (`src/main.rs:686:56`). DHCP lease drifted from `<OLD_LAN_IP>` to `<RELAY_LAN_IP>`. | Configure DHCP reservation / static IP for `enp19s0` and bind relay + client profile to the same configured endpoint. |
| Lid-close power policy | **CRITICAL** | No `/etc/systemd/logind.conf.d/` drop-in; `/etc/systemd/logind.conf` retains commented `suspend` defaults. | Add `/etc/systemd/logind.conf.d/99-ballistic.conf` with `HandleLidSwitch*=ignore` and disable suspend/hibernation. |
| Battery removed / AC-only | **HIGH** | AC online, no battery present. | Use a small UPS/surge protector and confirm BIOS `AC Recovery = Power On`. |
| Backup Wi-Fi (`wlp18s0b1`) | **HIGH** | `wlp18s0b1` was `DOWN` at audit time; kernel logs show `b43` probe error `-524` and `brcmsmac` warnings. | Configure higher-metric Wi-Fi failover (`metric 600` behind Ethernet `metric 100`) with timed rollback. |
| Tailscale remote overlay | **PENDING** | Both Mac and Dell (`ballistic`) have successfully enrolled in Tailscale; remote SSH verification over Tailscale remains pending. | Verify restricted ACL grant (`<MAC_TAILSCALE_IP>` → `<BALLISTIC_TAILSCALE_IP>` TCP `22`) and complete remote SSH test. |
| `ssh.socket` persistence & auth | **PASS** | `ssh.socket` `enabled` and `active`; `AuthenticationMethods publickey`. | Maintain key-only auth and restrict TCP `22` to LAN/Tailscale. |
| Boot network wait timeout | **MEDIUM** | `systemd-networkd-wait-online.service` timed out on prior boots. | Mark unused/secondary interfaces `optional: true` in netplan. |
| SMART & thermal tooling | **MEDIUM** | `smartctl` and `lm-sensors` not installed at initial audit (`sda` rotational HDD `ST9500325AS`). | Install `smartmontools` and `lm-sensors` for ongoing monitoring. |
| Automatic security updates | **PASS** | `unattended-upgrades` `enabled` and `active` (`20auto-upgrades` both `"1"`). | Confirm reboot scheduling policy for kernel updates. |
| CPU, RAM, swap, disk headroom | **PASS** | `4` threads, `90.2%` idle, `50.5°C` (`acpitz`), RAM `642Mi / 3.3Gi`, Swap `0B / 3.6Gi`, Disk `/` `10%` (`84G` free). | Healthy baseline. |
| Failed systemd units | **PASS** | `0` failed units (`multiflow-relay.service` was `activating (auto-restart)`). | Re-verify after relay bind fix. |
