# Threat Model & Security Architecture (`hwqa`)

## 1. Security Objectives
`hwqa` connects a natural-language LLM agent to local Linux hardware inspection primitives. The core security invariant is that **neither the user prompt, the LLM output, nor untrusted hardware descriptors can trigger arbitrary code execution, flag injection, arbitrary root file reads, or unintended telemetry exfiltration.**

---

## 2. Trust Boundaries

| Boundary | Untrusted Input | Enforcement Control | Implementation |
| :--- | :--- | :--- | :--- |
| **LLM -> OS Probes** | Tool names, arguments | Static closed `PROBE_REGISTRY`, regex + live `/sys/block` validation, `shell=False` | [broker.py](file:///c:/Users/mahes/Downloads/BADAMAN/src/hwqa/security/broker.py) |
| **Child Process Execution** | `LD_PRELOAD`, localized strings, runaway memory/CPU | Minimal env (`LC_ALL=C.UTF-8`), `RLIMIT_AS/CPU/FSIZE=0`, `PR_SET_NO_NEW_PRIVS`, optional Landlock LSM | [sandbox.py](file:///c:/Users/mahes/Downloads/BADAMAN/src/hwqa/security/sandbox.py) |
| **`/proc` & `/sys` Traversal** | Symlink races (TOCTOU), `..` traversal, FIFO/device nodes | `dirfd`-anchored `openat` (`O_NOFOLLOW`), confined `/sys`-only symlink hop cap (6), `fstat()` regular-file check | [live_linux.py](file:///c:/Users/mahes/Downloads/BADAMAN/src/hwqa/backend/live_linux.py) |
| **Privilege Separation (Tier-1)** | Root-only SMBIOS & SMART reads | Unprivileged LLM/UI; consent-gated fixed-subcommand `hwqa-priv-probe` (`pkexec`/`sudo`/systemd `CAP_DAC_READ_SEARCH`) | [hwqa-priv-probe](file:///c:/Users/mahes/Downloads/BADAMAN/bin/hwqa-priv-probe) |
| **Hardware Strings -> LLM** | BadUSB/NVMe/SMBIOS/EDID prompt injections | ANSI/control stripping, length clamping, heuristic detection, randomized session `<hw_obs nonce="...">` tags | [prompt_guard.py](file:///c:/Users/mahes/Downloads/BADAMAN/src/hwqa/security/prompt_guard.py) |
| **LLM Transport & Identifiers** | Remote endpoints, serials, MACs, UUIDs, `/home/<user>` | Loopback-only lock in `local_strict`; token masking with local-only opt-in restore; irreversible scrubbing in `remote_redacted` | [redactor.py](file:///c:/Users/mahes/Downloads/BADAMAN/src/hwqa/security/redactor.py) |
| **LLM Output -> User** | Hallucinated sizes, false slot math, optimistic speculation | Two-layer `SymbolicVerifier` checking unit-normalized intervals, slot arithmetic, and unobservable constraints | [verifier.py](file:///c:/Users/mahes/Downloads/BADAMAN/src/hwqa/agent/verifier.py) |

---

## 3. Notable Mitigated Failure Modes

1. **The `sudo dmidecode` Arbitrary-File-Read Trap**:  
   Granting `NOPASSWD: /usr/sbin/dmidecode` allows `dmidecode -d /etc/shadow` if flags are ever influenced. Instead, `hwqa-priv-probe` accepts only `dmi-memory`, `dmi-system`, or `nvme-smart <validated_block_name>`, never passing caller-supplied paths or flags to `dmidecode`.
2. **Sysfs Symlink Escape vs. Legitimate Kernel Links**:  
   Linux `/sys/block/nvme0n1/device` and `/sys/class/drm/card0/device` are legitimate relative symlinks within `/sys`. Walking from a pinned root `dirfd` resolves `/sys` symlinks strictly in-memory, rejecting any target escaping `/sys/`.
3. **D3cold Optimus dGPU Wakeups**:  
   Probing `nvidia-smi` unconditionally can wake a suspended discrete GPU from `D3cold` and drain laptop battery. `collect_pci_and_gpu` checks `power/runtime_status` first and skips intrusive probes unless explicitly requested.
4. **Soldered LPDDR & Hybrid Flex-Mode Hallucinations**:  
   SMBIOS Type 16 often reports the SoC controller's maximum theoretical capacity even when LPDDR5 is soldered (`Form Factor: Row of chips`). `analyze_memory_quirks` and `SymbolicVerifier` block false *"you can add a stick"* responses on soldered laptops.
