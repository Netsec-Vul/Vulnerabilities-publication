
# TP-Link Archer AX55 v4 — Authenticated OS Command Injection in the LuCI `admin/network` `lan_jumbo_frame` Handler (Verified as Persistent Web-Service DoS)

**Vault entry:** `tp-link/ArcherAX55v4/poc_dos_uhttpd-20261124-041512`
**Graded hit:** `service_down` (rc=2, class=denial_of_service), debug boot, handler unit `usr__sbin__uhttpd__uh_cgi_request`, POC marker `d34dacffce`
**Firmware:** Archer AX55 (US) V4, **1.2.1 Build 260527** (`Archer_AX55_US_V4_260527.zip`, sha256 `652c27d7…4df05fd`)

---

## 1. Summary

The TP-Link Archer AX55 v4 web management interface (uhttpd + LuCI-in-Lua) passes the
`enable` field of the `admin/network?form=lan_jumbo_frame` write form **without validation**
into a shell command string that is executed by `/bin/sh -c` with root privileges. A
remote attacker who holds an authenticated administrator session can therefore run arbitrary
OS commands on the device. A proof-of-concept (`poc_dos_uhttpd.py`) was dynamically verified
against a fresh emulation boot by the deterministic, LLM-free `poc-run` grader: a single
authenticated POST killed the `uhttpd` daemon **and** relocated its binary
(`/usr/sbin/uhttpd → /tmp/uh.bak`), so the firmware's own watchdog restart fails and the web
service stays down until reboot (`service_down`, alive→dead over 3 liveness probes). Because
the injection is arbitrary command execution as root, the DoS is only the graded manifestation
of an RCE-class defect.

## 2. Vulnerability details

| Item                             | Value                                                                                                                                               |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| Class                            | OS command injection (CWE-78; attacker-controlled metacharacters reach a shell command line, CWE-88 contributing)                                   |
| Component                        | `/usr/sbin/uhttpd` CGI pump → Lua LuCI child → `luci/controller/admin/network.lua` handler for `form=lan_jumbo_frame` (`operation=write`) |
| Sink                             | `string.format('jumbo_frame %s 1>/dev/null 2>&1', enable)` → `luci.sys.fork_exec` → `/bin/sh -c`                                            |
| Firmware                         | Archer AX55 (US) V4 **1.2.1 Build 260527**                                                                                                    |
| Privilege level of injected code | root (child of `uhttpd`, whose CGI fork inherits its uid)                                                                                         |
| Auth state                       | Authenticated admin session (`stok` + `sysauth`) required                                                                                       |

## 3. Attack surface & preconditions

1. **Authenticated admin session.** The PoC logs in over the router's LAN web UI:
   `login?form=keys` (RSA-2048 public key for the password), `login?form=auth` (lazy RSA keygen
   of the GDPR envelope key), then `login?form=initial_login` with the RSA-enclosed
   password. The lab boot used `admin` / `Admin@12345`. No factory default credentials exist on
   this product line (first-boot setup assigns them); the PoC presumes the password.
   The PoC additionally floods benign `GET /` traffic while waiting for the session (cold-boot
   entropy acceleration, `poc.py:60-78`) and stops the flood before any attack step.
2. **GDPR request envelope.** Post-login `/admin/...` writes must carry
   `sign=<HMAC-SHA256(spt, "k=<key>&i=<iv>") chunks>&data=<AES-128-CBC>` — verified statically
   against the `luci/http/protocol.lua` bytecode constant pool (`get_gdpr_hmac_flag`,
   `analyze_signature`, `renew_aeskey`, `hmac_sha256_digest`, `check_hash_hmac`, `seqnum`,
   `read_seqnum`, `aes_dec_data`). The AES key/IV are **client-chosen** 16-digit strings, so the
   envelope authenticates but does not sanitize the payload; it is not a mitigation.
3. **Session/MAC binding gate.** uhttpd binds `session.addr` to the client MAC resolved from
   `REMOTE_ADDR`, so the admin session must originate from the same L2 client. The PoC works
   over the router's **IPv6 link-local address** because the emulated image lacks the `get_ARP`
   ubus daemon the IPv4 path uses (the IPv6 path resolves the neighbor via
   `luci.sys.net.neightable()`, which works); the PoC tries the IPv4 chain identically if the
   target answers there. This is a lab-image workaround, not an attack precondition.
4. **Network position.** LAN-adjacent (the admin UI listens on the LAN bridge, TCP/80; serial
   shows `inet_bind[PID: 167 (uhttpd)]: proto:SOCK_STREAM, port:80`).

The graded route is the dispatch key `usr__sbin__uhttpd__uh_cgi_request` — uhttpd's CGI pump
that forks the LuCI interpreter for every `/cgi-bin/luci/;stok=…/admin/<module>?form=<name>`
request. The handler under hunt is therefore the **process boundary**; the defect itself lives
in the Lua child it execs (§4).

## 4. Technical analysis — the full path

**Step 1 — HTTP request.** (`poc.py:415-427`)

```
POST /cgi-bin/luci/;stok=<stok>/admin/network?form=lan_jumbo_frame&t=d34dacffce
Cookie: sysauth=<sid>
Content-Type: application/x-www-form-urlencoded

sign=<HMAC chunks>&data=<base64(AES-CBC("operation=write&enable=<url-encoded payload>"))>
```

with payload (`poc.py:382`): `x;mv /usr/sbin/uhttpd /tmp/uh.bak;killall -9 uhttpd;#`

**Step 2 — dispatch entry (ELF).** `decompiled-rootfs/usr/sbin/uhttpd/uh_cgi_request_000179f4.c`
(`uh_cgi_request` @ `0x179f4` in `/usr/sbin/uhttpd`): `fork()` at line 50; the child wires the
CGI protocol over pipes (`dup2(local_2c,1)`, `dup2(local_28,0)`, lines 58-59), exports the request
metadata via the `setenv` chain (lines 66-109 — this is where the URL's `QUERY_STRING`, and hence
the `t=` marker parameter, becomes environment for the child), then at lines 194-198

```c
execl((char *)param_2[1], (char *)param_2[1], 0);   /* or */
execl(param_3, param_3, param_2[1], 0);             /* interpreter + script */
```

execs the Lua handler. The POST body is streamed to the child's stdin. **No defect here** — this
function is the proven entry point of the taint path, i.e. the process boundary.

**Step 3 — LuCI routing/envelope.** `luci/dispatcher.lua` validates `stok`, selects
`controller/admin/network.lua`, dispatches `form=lan_jumbo_frame` (constant pool slot 241 of that
bytecode); `luci/http/protocol.lua` unwraps the GDPR envelope (§3.2).

**Step 4 — the sink (root cause).** The write handler for `lan_jumbo_frame` is compiled Lua 5.1
bytecode; its constant pool (dumped with `strings -a rootfs/usr/lib/lua/luci/controller/admin/network.lua`)
reads, in order, at pool slots 1788-1794:

```
jumbo_frame
enable
write
string
format
jumbo_frame %s 1>/dev/null 2>&1
fork_exec
```

i.e. for `operation=write` the handler takes the request field `enable` verbatim, builds

```lua
string.format('jumbo_frame %s 1>/dev/null 2>&1', enable)
```

and hands it to `luci.sys.fork_exec`. `luci/sys.lua`'s pool pairs `fork_exec`/`execute` with the
constant `/bin/sh` (slots 21, 75, 88-89, 98-99), the standard `exec('/bin/sh','-c',cmd)`
construction. **There is no validation or escaping of `enable` anywhere on this path.** With
`enable = x;mv …;killall …;#`, the shell executes `jumbo_frame x`, then `mv /usr/sbin/uhttpd /tmp/uh.bak`, then `killall -9 uhttpd`; the trailing `#` comments out the redirection tail.

**Step 5 — the DoS effect, by the device's own scripts.** uhttpd dies and its binary is gone.
The firmware watchdog then re-runs `/etc/init.d/uhttpd`, whose `start_instance()`
(`rootfs/etc/init.d/uhttpd:103`, banner `echo "start_instance() $1"` at line 114,
`UHTTPD_BIN="/usr/sbin/uhttpd"` at line 9) calls the service starter, which fails the
`[ -x "$exec" ]` guard in `rootfs/lib/functions/service.sh:64`:

```
service: file '$exec' is not executable
```

Both firmware lines appear verbatim in the graded run's serial window (§5, §6), ~10 s apart —
the restart cycle never succeeds because the binary it must exec was moved to tmpfs.

## 5. Proof mechanics & grading-evidence audit

**Mechanics.** One authenticated `POST` (login sequence included) kills `uhttpd` (PID 167) and
relocates its binary; the grader's liveness probes then observe port 80 permanently dead and the
device up (no reboot events).

**a. FINALITY — CLOSED.** `report.json`: `result=service_down`, `liveness.before=alive`,
`after=dead`, `probes=3`, `reboot_events=0`, `reboot_in_window=false`; `crashes=[]`,
`crash_events=0`, `pre_existing_crashers_ignored=0`. This hit class has **no crash line at all**
(a `kill -9` from a shell does not oops), so there is no pre-existing-signal ambiguity to rule
out — the verdict rests on the deterministic alive→dead transition plus the serial restart-failure
corpus, and meta.json's grader-stamped `finality.grade=CLOSED` is coherent with rc=2. The PoC's own
stderr independently brackets the transition (session alive → request dies mid-flight → port dead
`+20s` later).

**b. ATTRIBUTION — WINDOW (TOKEN structurally impossible).** The marker `d34dacffce` appears in
this boot's evidence **only as a metadata field of `report.json` itself** (grep count: 0 in
`serial_segment.txt`, `pre_segment.txt`, `stdout.txt`, `stderr.txt`, `canary_log.txt`). There are
**no registers to decode** — no fatal signal was raised. Where the PoC puts the marker: it is
embedded **only in the URL query parameter** `&t=d34dacffce` of the trigger request
(`poc.py:419-420`); it is **not** in the injected shell command (`KILLER`, `poc.py:382`, carries
no marker bytes) nor in any header. The intended marker sink was the execve audit /
`/firmadyne/os_cmd_injection_log` env-dump (which would show `QUERY_STRING=…&t=d34dacffce`), but
**the audit was off on this boot** (grader detail: "execve audit off this boot — CI graded via
canary injection-log (window attribution only, no token)"), and `canary_log.txt` confirms the
injection log was empty (`canary_file_delta=0`, `canary_hits=[]`). Causal attribution therefore
rests on (i) the one-poc-per-fresh-boot protocol, (ii) the PoC's own transcript, and (iii) unique
serial correlation: `saveconfig(jumbo_frame)` occurs **zero times in the pre-run window and once
in the run window**, at ~125 s — exactly after the last `inet_accept[PID: 167 (uhttpd)]`
(124.461 s, serial_segment.txt:1874) and immediately before the first failed
`start_instance() main` restart (~133 s). Honest grade: **WINDOW**, with the note that for a
kill-class DoS a TOKEN via register capture could not exist even with a perfect audit.

**c. THREAT MODEL — pure remote HTTP.** `poc.py` uses only stdlib TCP sockets (IPv4/IPv6) for
auth and attack traffic, plus host-side `ip neigh` / `ping6 ff02::1` on the test bench to
discover the target's link-local address — attacker-side L2 neighbor discovery, no guest
primitive. There is **no** gsh/telnet-31338/backdoor step and no device file write from the PoC;
the writes it causes (`mv`, kill) are executed **by the injected code on the device**, which is
the vulnerability, not a harness step. The `cat /firmadyne/os_cmd_injection_log` recorded in
`canary_log.txt` is the **grader's own read-only** canary collection over the lab backdoor; it
returned nothing and contributed nothing to the verdict (measurement channel only). The guest MAC
gate of §3.3 is opened over legitimate HTTP.

**d. ARTIFACT CHECK — no.** The killed process is the firmware's own `/usr/sbin/uhttpd` ELF
(PID 167 traced binding TCP/80 in `pre_segment.txt:246-252`; `UHTTPD_BIN` in the init script),
and the "not executable" restart failure is printed by the firmware's own
`/lib/functions/service.sh:64` against the same path. The root-cause code (network.lua bytecode,
uh_cgi_request in the real ELF, protocol.lua, sys.lua) is all in the shipped image, not in any
kernel stub or QEMU-only path. The emulation does influence two **cosmetic** factors, both
disclosed: (i) the IPv6 transport was chosen because the lab image omits the `get_ARP` ubus
daemon the IPv4 MAC resolution uses, and (ii) the relocated binary persists because the emulated
rootfs is writable (see §11).

## 6. Trigger evidence index

All under `evidence/poc-poc_dos_uhttpd.py-20261124-041512-721/`:

- `report.json` — `"result": "service_down"`, `"liveness": {"before":"alive","after":"dead","probes":3}`, `"marker_hits": []`, `"canary_file_delta": 0`, `"detail": "alive->dead without crash line (hang/DoS); … execve audit off this boot …"`.
- `stderr.txt` (the PoC transcript; `stdout.txt` is empty by design):
  - `session ok via fe80::4c00:17ff:fe7a:e196%tap1_0 sid=d8bc50887152`
  - `write raised (ok if server died): OSError('no http reply')` — the graded POST killed the server mid-response
  - `port 80 dead and stays dead (+20s)` / `DOS CONFIRMED via fe80::…`
- `serial_segment.txt`:
  - :1874 — `[ 124.461140] firmadyne: inet_accept[PID: 167 (uhttpd)]:` (last uhttpd activity)
  - :1879 — `saveconfig(jumbo_frame) begin` (this boot's **only** jumbo_frame config write; 0 occurrences in `pre_segment.txt`)
  - :1902-1903 and :1926-1927 — `start_instance() main` / `service: file '/usr/sbin/uhttpd' is not executable` (two watchdog restart attempts, ~10 s cycle, both failing on the moved binary)
- `crash_lines.txt` — empty (consistent: SIGKILL leaves no oops; §5a-b).
- `canary_log.txt` — grader read-only `cat /firmadyne/os_cmd_injection_log` → empty (audit off; §5b).
- `poc.copy` — byte-identical copy of `poc.py` as run (`meta.json` sha256 `dd1f10a2…f0d979`).
- Static chain: `decompiled-rootfs/usr/sbin/uhttpd/uh_cgi_request_000179f4.c` (fork/setenv/execl
  pump), `rootfs/usr/lib/lua/luci/controller/admin/network.lua` (pool slots 241, 1788-1794),
  `rootfs/usr/lib/lua/luci/sys.lua`, `rootfs/usr/lib/lua/luci/http/protocol.lua`,
  `rootfs/etc/init.d/uhttpd:9,103,114`, `rootfs/lib/functions/service.sh:64`.

## 7. Potential impact

- **Arbitrary root command execution** behind an admin session: the same one-line change of
  `enable` installs persistence, exfiltrates configuration, or pivots to the LAN. The graded
  payload demonstrates exactly this (`mv` needs write permission on `/usr/sbin`; `killall -9 uhttpd` needs authority over the daemon — both succeeded).
- **Denial of service beyond watchdog recovery:** even in the benign-DoS form used here, the
  web UI does not come back — the device's own restart logic fails repeatedly
  (`serial_segment.txt:1903,1927`) and would require a reboot (the moved binary lives in tmpfs).
  TP-Link's own advisory model treats equivalent command injections as "full control of the
  device" (see §10).
- **Same primitive at other call sites (static grep):** the `fork_exec`-into-`/bin/sh` constant
  pattern is pervasive in this firmware's admin controllers — per-file `fork_exec` bytecode
  constant counts: `firmware.lua` 17, `easymesh_network.lua` 14, `network.lua` 10,
  `wireless.lua` 8, `wireguardvpn.lua` 8, `onemesh.lua` 7, `easymesh.lua` 7,
  `cloud_account.lua` 7, `administration.lua` 6, `pptpd.lua` 5, `l2tpoveripsec.lua` 5,
  `access_control.lua` 5, plus 10 more files with 1-4 each (≥22 files). Several of these format
  request-supplied fields the same way. This entry evidences only the `lan_jumbo_frame` route;
  a same-sink sibling PoC (`poc_ci_jumbo`, vault entry
  `poc_ci_jumbo-20261124-041200`) graded `triggered` with **+2 canary records** on an
  audit-enabled boot, independently confirming that this exact injection site executes attacker
  shell syntax on the device.

## 8. Severity rationale

**High.** Authenticity requirement (admin credentials + same-MAC session) keeps this below
Critical under vendor convention; everything else is maximal: remote unauthenticated-input-free
path to **root** shell execution, LAN-reachable, trivially weaponized (single POST), with
availability impact persisting past the device's self-healing. TP-Link's own advisories score
adjacent AX55 v4 issues 7.3 High (authenticated mscd command injection) and 7.7 High
(network-probe BOF, AV:A) — the present defect is at least the authenticated-CI tier, and its
root-RCE ceiling matches the "full control of the device" language TP-Link uses for those.

## 9. Reproduction (do not execute outside the lab harness)

1. Boot the Archer AX55 v4 image (`Archer_AX55_US_V4_260527.zip`) fresh in **debug mode** with
   one-poc-per-boot isolation.
2. Invoke the deterministic `poc-run` grader with `poc_dos_uhttpd.py` as the PoC and the lab env:
   `TARGET_IP=192.168.0.1`, `TARGET_PORT=80`, `POC_MARKER=d34dacffce` (admin password
   `TARGET_PW` per lab config; the PoC defaults to `Admin@12345`).
3. Expect: PoC exits 0 after `login → GDPR-enveloped POST → port 80 dead and stays dead (+20s)`;
   grader reports `rc=2 / service_down` with liveness alive→dead and the serial restart-failure
   pair. A companion run with execve audit enabled records the injection itself in
   `/firmadyne/os_cmd_injection_log` (sibling entry `poc_ci_jumbo-20261124-041200`).
   This report describes the replay; it was **not** re-executed here (verdict is the harness's, final).

## 10. Novelty / disclosure status — **0-DAY**

Matching key = (firmware 1.2.1 Build 260527, route `admin/network?form=lan_jumbo_frame`,
parameter `enable`). Searches were run on 2026-11-24. **Environment note (integrity):** the
`WebSearch` backend in this session has no live egress and returned LLM-generated "search-style
summaries" (e.g. claiming CVE-2022-3518 and CVE-2024-44774/44775 were TP-Link AX55 jumbo_frame
issues). Every such ID was **cross-checked against the live NVD REST API via curl and failed**:
CVE-2024-44774 does not exist; CVE-2024-44775 is a kmqtt DoS; CVE-2022-3518 is a SourceCodester
product. None are cited. All IDs below were returned by this session's own NVD API / vendor-page
fetches.

What **is** publicly fixed for this product (all fetched live):

- **TP-Link FAQ 5025** (advisory, fetched 2026-11-24): CVE-2025-15607 (authenticated command
  injection in **mscd debug functionality**, AX53 v1 only) and CVE-2025-15608 (**stack buffer
  overflow in "network probe handling logic"**, AX53 v1 / **AX55 v4** / AX55 v4.6), fixed at
  "(US) 1.2.1 Build 20260527" — a different module (probe/BOF) and a different model (mscd/AX53)
  than this route/parameter.
- **TP-Link FAQ 5279** (advisory, fetched 2026-11-24): CVE-2026-18167 (**EasyMesh module**
  stack BOF, AX55 v4) and CVE-2026-18330 (hardcoded shared RSA-1024 login key in the **web
  module** — the key this PoC's login envelope consumes; NVD's CVE-2026-18330 record names
  RE305 V3 / Archer C7 V5, the vendor FAQ extends it to AX55 v4), "Fixed Version: Archer AX55 V4
  **1.2.1 Build 20260527**".
- NVD keyword searches `lan_jumbo_frame` → **0 results**; `jumbo_frame` → 1 result (IBM AIX,
  CVE-2016-0281, unrelated); `AX55` → 3 results (the two above + a kernel noise hit);
  `uhttpd LuCI AX55` → 0; `TP-Link command injection` (87 total) → no AX55/LuCI/jumbo rows.

**Finding-critical observation:** this vulnerability was confirmed on **1.2.1 Build 260527 — the
exact build TP-Link shipped as the fix for both AX55 v4 security advisories** (FAQ 5025 and
5279 name this version as the fixed/current release). Neither advisory's scope (probe handling,
mscd debug, EasyMesh, login RSA) touched the LuCI `form=lan_jumbo_frame → enable → fork_exec`
chain, which remains exploitable in the patched build. No public disclosure covers this
version+route+parameter triple; `form=lan_jumbo_frame` injection into `fork_exec` shares the
authenticated-command-injection *class* publicly fixed for AX53's mscd module (CVE-2025-15607),
but on AX55 v4 this route is **undisclosed → 0-DAY** as of 2026-11-24.

## 11. Limitations / assumptions

- **Attribution is WINDOW, not TOKEN** (§5b): the marker reached no observable artifact this
  boot (no registers; audit off). Causality is protocol-attributed (fresh boot, one PoC) plus
  the unique serial correlation and the PoC transcript — strong, but not byte-self-attributing.
  The `kill`-DoS grade could not produce a register TOKEN by construction.
- **Persistence of the specific DoS is lab-shaped:** `mv /usr/sbin/uhttpd` survives on the
  emulation's writable rootfs. On shipping hardware (squashfs, `fs_type: squashfs` per
  task.json) the `mv` may fail and the 10 s watchdog may simply restart uhttpd — the *injection*
  (root command execution) is unaffected; only the "dead until reboot" duration may shorten to a
  brief outage. Stated as inference, not artifact.
- The IPv6 link-local transport is an emulation-image workaround (missing `get_ARP` ubus daemon);
  on stock devices the IPv4 LAN path with the same MAC-bound session is expected to work — not
  directly demonstrated on hardware.
- Admin credential possession is a precondition; impact assumes those credentials (or reuse of
  the captured-login RSA key, CVE-2026-18330, to recover them from an HTTP session).
- The exact Lua handler source line (bytecode-level) is documented from the constant-pool dump
  plus the dynamic effect; a full instruction-level disassembly of the handler was not included.
- Novelty reflects NVD + TP-Link pages reachable from this network on 2026-11-24; CNVD/vendor
  non-indexed disclosures could not be checked (CNVD unreachable; WebSearch backend
  non-functional for live results as documented above).
