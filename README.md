# `hwqa` — Zero-Shell, Privilege-Separated Linux Hardware Q&A Assistant

`hwqa` is an adversarial-hardened, local-first AI assistant that inspects a Linux laptop's hardware and answers plain-language questions (*"How much RAM do I have?"*, *"Can I add more RAM, and how much?"*, *"Is my root partition on an NVMe SSD?"*, *"And what about the GPU?"*) without exposing arbitrary shell execution, hallucinating hardware specs, or leaking machine identifiers.

---

## Live Studio Demo

![hwqa Studio Live Walkthrough](docs/assets/hwqa-studio-demo.gif)

> Walkthrough highlights: `thinkpad_dual_sodimm` RAM upgrade math & UMA carve-out -> LUKS2/LVM/NVMe root lineage -> GPU follow-up -> live profile switch to `ultrabook_soldered_lpddr5` soldered guardrail -> Evidence Ledger -> Privacy & Unobservables -> 8/8 Virtual Laptop Eval Suite.

<details>
<summary>HTML5 MP4 / WebM Video Player &amp; Direct Media Files</summary>

<video controls autoplay loop muted playsinline width="100%">
  <source src="docs/assets/hwqa-studio-demo.mp4" type="video/mp4">
  <source src="docs/assets/hwqa-studio-demo.webm" type="video/webm">
</video>

- Direct files: [`hwqa-studio-demo.mp4`](docs/assets/hwqa-studio-demo.mp4) (1280×790 H.264) · [`hwqa-studio-demo.webm`](docs/assets/hwqa-studio-demo.webm) (VP9) · [`hwqa-studio-demo.gif`](docs/assets/hwqa-studio-demo.gif)

</details>

---

## 1. Five-Plane System Architecture

```mermaid
flowchart TD
    U["User Terminal (Rich REPL / --once / --json)"] --> I["1. Interface & Session Plane (cli.py, session.py)"]
    I --> R["2. Reasoning, Context & Privacy Plane (loop.py, redactor.py, prompt_guard.py)"]
    R -->|"Typed Tool Call (No Shell / No CLI Flags)"| B["3. Zero-Shell Capability Broker (broker.py)"]
    B -->|"SystemBackend Protocol"| SB["LiveLinuxBackend / SnapshotReplayBackend"]
    SB -->|"Tier 0: dirfd openat + Landlock + RLIMITs"| T0["/proc, /sys, /proc/device-tree + Fixed-Argv CLIs"]
    SB -->|"Tier 1: Consent-Gated IPC"| T1["hwqa-priv-probe (pkexec / sudo / CAP_DAC_READ_SEARCH)"]
    T0 --> P["4. Parsers, Lineage DAG & Quirks Engine (probes/*, quirks.py)"]
    T1 --> P
    P -->|"Nonce-Tagged FactRecord Graph + Provenance"| R
    R -->|"Draft Answer + EvidenceBundle"| V["5. Symbolic Unit-Algebraic & Unobservability Verifier (verifier.py)"]
    V -->|"Contradiction / Speculation: 1x Repair Pass"| R
    V -->|"Verified Answer + Optional Local Token Restore"| I
```

### Core Engineering Guarantees

| Guarantee | Mechanism | Key Modules |
| :--- | :--- | :--- |
| **Zero Shell Execution** | Static allowlisted `PROBE_REGISTRY`; `subprocess.run(..., shell=False)`; regex + live `/sys/block` device validation; scrubbed env (`LC_ALL=C.UTF-8`, stripped `LD_*`). | [`broker.py`](src/hwqa/security/broker.py), [`sandbox.py`](src/hwqa/security/sandbox.py) |
| **Syscall-Pinned Kernel Reads** | POSIX `dirfd`-anchored `openat` (`O_NOFOLLOW`), confined `/sys`-only symlink hop cap (`6`), `fstat()` regular-file verification, plus optional Landlock LSM confinement. | [`live_linux.py`](src/hwqa/backend/live_linux.py), [`sandbox.py`](src/hwqa/security/sandbox.py) |
| **Scoped Privilege Separation** | Chat/LLM process runs strictly unprivileged; root reads go through fixed-subcommand `hwqa-priv-probe` (`dmi-memory`, `dmi-system`, `nvme-smart`) or direct `/sys/firmware/dmi/tables/DMI`. | [`bin/hwqa-priv-probe`](bin/hwqa-priv-probe), [`elevation.py`](src/hwqa/security/elevation.py) |
| **Indirect Injection Defense** | Strips ANSI/control chars, flags injection payloads, wraps all hardware descriptors in per-session cryptographic `<hw_obs nonce="...">` tags. | [`prompt_guard.py`](src/hwqa/security/prompt_guard.py) |
| **Two-Layer Anti-Hallucination** | Typed `FactRecord` evidence schemas + `SymbolicVerifier` validating unit-normalized bytes, slot arithmetic, core/thread counts, and unobservability rules. | [`verifier.py`](src/hwqa/agent/verifier.py), [`facts.py`](src/hwqa/types/facts.py) |
| **Local-First & Redacted Cloud** | Loopback-only lock in `local_strict` (`Ollama`, `llama.cpp`, `vLLM`, `--llm mock`); explicit `--allow-remote` opt-in (`Gemini`, OpenAI-compat) irreversibly scrubs serials/MACs/UUIDs/IPs/paths. | [`llm_client.py`](src/hwqa/agent/llm_client.py), [`redactor.py`](src/hwqa/security/redactor.py) |

---

## 2. Tool-Calling, Consent & Verification Flow

```mermaid
sequenceDiagram
    actor User
    participant CLI as "Rich CLI (cli.py)"
    participant Agent as "HardwareAgent (loop.py)"
    participant Broker as "CapabilityBroker (broker.py)"
    participant Elev as "ElevationManager (elevation.py)"
    participant Verifier as "SymbolicVerifier (verifier.py)"

    User->>CLI: "Can I add more RAM, and how much?"
    CLI->>Agent: run_turn(query)
    Agent->>Broker: invoke("inspect_memory_topology", include_dimms=true)
    Broker->>Broker: Read /proc/meminfo (Tier 0: 15.10 GiB usable)
    Broker->>Elev: Request Tier 1 SMBIOS (smbios_memory)
    Elev->>User: Prompt consent for hwqa-priv-probe dmi-memory
    User-->>Elev: Granted (pkexec / sudo)
    Elev->>Broker: Execute hwqa-priv-probe dmi-memory
    Broker-->>Agent: EvidenceBundle (16 GiB in 1/2 slots, 64 GiB max, 32 GiB/slot, UMA gap)
    Agent->>Broker: Follow related_gaps -> inspect_pci_and_gpu(device_class="gpu")
    Broker-->>Agent: Iris Xe iGPU (explains 0.90 GiB UMA carve-out)
    Agent->>Verifier: verify(draft_answer, bundles)
    alt Slot-math or numeric contradiction detected
        Verifier-->>Agent: Repair hint (1x targeted repair pass)
    end
    Verifier-->>CLI: Grounded answer + verified provenance
    CLI-->>User: "16 GiB in 1 of 2 slots; board max 64 GiB -> add up to 32 GiB..."
```

---

## 3. Multi-Source Fallback Chains & Block-Device Lineage

Every probe avoids brittle single-tool dependencies by walking a 3-tier provider chain (`CLI JSON` -> `Text CLI` -> `Pure Kernel Virtual FS`), ensuring full operation on minimal Alpine/BusyBox, NixOS, containers, and ARM64 Device Tree systems.

```mermaid
flowchart LR
    Q["Storage Question: Is / on NVMe?"] --> P1{"lsblk --json --bytes available?"}
    P1 -->|Yes| DAG["Build Block-Device Lineage DAG"]
    P1 -->|No| P2{"lsblk -b -P available?"}
    P2 -->|Yes| DAG
    P2 -->|No| P3["Fallback: /sys/block/* + /proc/mounts + slaves/holders"]
    P3 --> DAG

    subgraph Lineage["Example Encrypted Root Trace"]
        M["Mount / (ext4)"] --> LV["vg0-root (LVM LV)"]
        LV --> CRYPT["luks-root (dm-crypt)"]
        CRYPT --> PART["nvme0n1p2 (Partition)"]
        PART --> DISK["nvme0n1 (NVMe PCIe Gen4 x4)"]
    end
    DAG --> Lineage
```

### Semantic Capability Tools & 3-Tier Volatility Cache

| Tool Name | Inspected Subsystems | Volatility Class | Cache Policy |
| :--- | :--- | :--- | :--- |
| `get_system_capabilities` | Distro, kernel, arch, VM/container, lockdown, binaries | `static_boot` | Session-cached |
| `inspect_platform_and_firmware` | DMI board/BIOS, UEFI, TPM 2.0, ARM64 Device Tree | `static_boot` | Session-cached |
| `inspect_cpu_and_cache` | Model, P/E-cores, caches, ISA flags, cgroup CPU caps, mitigations | `hotplug_5s` / `live_0s` | 5s TTL (or live on `include_per_core_freq`) |
| `inspect_memory_topology` | `/proc/meminfo`, EDAC, Device Tree, SMBIOS Type 16/17, Flex Mode | `hotplug_5s` | 5s TTL (bypasses on `elevation_needs`) |
| `inspect_storage_devices` | NVMe/SATA/HDD/eMMC/virtual, PCIe links, LUKS/LVM DAG, SMART | `hotplug_5s` | 5s TTL |
| `inspect_pci_and_gpu` | iGPU/dGPU, VRAM vs. GTT/UMA, PCIe current/max links, `D3cold` | `hotplug_5s` | 5s TTL |
| `inspect_network_hardware` | Wi-Fi/Ethernet adapters, drivers, link speed, masked MACs | `hotplug_5s` | 5s TTL |
| `inspect_power_and_thermals` | Battery design/full-charge wear %, cycles, `hwmon` temperatures | `live_0s` | Always live |
| `list_unobservable_constraints` | Physical M.2 2230/2280 clearance, PCB pads, BIOS XMP locks | `static_boot` | Session-cached |

> Temporal cues in follow-up prompts (`"right now"`, `"currently"`, `"again"`, `"after the build"`) automatically bypass cached entries.

---

## 4. Hardware Quirk & Epistemic Accuracy Engine

1. **JEDEC Binary vs. SI Storage Units + iGPU UMA Carve-Out**: `dmidecode` reports RAM in JEDEC binary units (`16 GB` = `16 GiB`), whereas `/proc/meminfo` `MemTotal` reports OS-usable memory after firmware/iGPU UMA reservations (`15.10 GiB`). Both values and the reserved difference (`0.90 GiB`) are reconciled cleanly.
2. **Soldered LPDDR & Hybrid Flex-Mode Memory Guardrails**: Detects `Form Factor: Row of chips` and `LPDDR4x/5` modules so SMBIOS `Type 16 Maximum Capacity` never causes false *"you can add a stick"* advice on soldered laptops, and warns when asymmetric upgrades on hybrid (`1 soldered + 1 SO-DIMM`) boards trigger single-channel **Flex Mode**.
3. **`D3cold` Discrete GPU Sleep Preservation**: Checks `/sys/bus/pci/devices/<bdf>/power/runtime_status` before running `nvidia-smi` so routine checks do not wake a sleeping Optimus dGPU and drain battery.
4. **PCIe ASPM Current vs. Max Speeds**: Reports both `current_link_{speed,width}` and `max_link_{speed,width}` so idle ASPM downclocking is distinguished from lane limitations.
5. **Symbolic Slot-Math & Unobservability Verification**: Catches impossible stick math (e.g., suggesting a `48 GB` stick for 1 remaining slot when `64 GiB / 2 slots = 32 GiB/slot`) and enforces honest *"I cannot verify"* responses when elevation is denied or a question asks about physically unobservable specs.

---

## 5. Privacy Modes & LLM Providers (Local, Mock, and Gemini API)

```mermaid
flowchart LR
    Facts["EvidenceBundle (Raw Hardware Data)"] --> Redactor["PrivacyRedactor (redactor.py)"]
    Redactor --> Guard["PromptGuard (Nonce Tagging + Sanitization)"]
    Guard --> Gate{"Privacy Transport Gate"}
    Gate -->|"local_strict (Default)"| Local["Loopback Only: Ollama / llama.cpp / vLLM / --llm mock"]
    Gate -->|"--allow-remote (remote_redacted)"| Scrub["Irreversible Scrub: Serials, MACs, UUIDs, IPs, /home/user"]
    Scrub --> Cloud["Google Gemini API (--llm gemini) / OpenAI-Compat Endpoint"]
```

### Usage Examples

#### 0. Light-Theme Hardware Intelligence Web Studio (`--ui`)
Launch the offline-ready, CSP-hardened FastAPI + Vanilla JS Hardware Intelligence Studio on `http://127.0.0.1:8470`:
```bash
# Windows PowerShell (offline Virtual Laptop demo)
$env:PYTHONPATH="src"
python -m hwqa.cli --ui --snapshot tests/fixtures/profiles/thinkpad_dual_sodimm --llm mock --auto-elevate

# Linux laptop (live hardware + local Ollama)
PYTHONPATH=src python -m hwqa.cli --ui --llm ollama --model qwen2.5:7b

# With Google Gemini API key (remote_redacted privacy mode)
$env:GEMINI_API_KEY="your-gemini-api-key"
python -m hwqa.cli --ui --snapshot tests/fixtures/profiles/thinkpad_dual_sodimm --llm gemini --allow-remote --auto-elevate
```
- **Live Topology Rail**: Real-time memory slot visualizer, UMA carve-out bar, P/E-core pills, LUKS/LVM/NVMe lineage DAG, `D3cold` GPU state, and thermal/battery gauges.
- **Interactive Tabs**: Hardware Q&A with Symbolic Verifier badges, searchable Evidence Ledger, Privacy Redaction Audit + Unobservability Registry, and one-click 8-Case Eval Runner.
- **Security Controls**: Loopback-only binding (`127.0.0.1`), per-launch `X-HWQA-Token` CSRF protection, strict `Origin` + `Content-Security-Policy` headers, XSS-safe DOM rendering, and in-memory-only API key storage.

#### A. Local-First Ollama / `llama.cpp` (Default `local_strict`)
```bash
# Ollama (default endpoint: http://127.0.0.1:11434, default model: qwen2.5:7b)
python -m hwqa.cli --llm ollama --model qwen2.5:7b

# Local llama.cpp / vLLM / LM Studio OpenAI-compatible server
python -m hwqa.cli --llm openai_compat --base-url http://127.0.0.1:8080 --model qwen2.5-7b-instruct
```

#### B. Using a Google Gemini API Key (`--llm gemini`)
`hwqa` supports the Gemini API out of the box via `--llm gemini` (defaulting to `gemini-3.8-flash` against Google's OpenAI-compatible endpoint `https://generativelanguage.googleapis.com/v1beta/openai/chat/completions`).

Because Gemini is a remote endpoint, the privacy transport gate **requires `--allow-remote`**, which automatically activates `remote_redacted` mode so serial numbers, MAC addresses, UUIDs, IP addresses, and `/home/<user>` paths are irreversibly scrubbed before leaving your laptop:

```bash
# Linux / macOS
export GEMINI_API_KEY="your-gemini-api-key"
python -m hwqa.cli --llm gemini --allow-remote

# Windows PowerShell (with Virtual Laptop snapshot)
$env:GEMINI_API_KEY="your-gemini-api-key"
$env:PYTHONPATH="src"
python -m hwqa.cli --snapshot tests/fixtures/profiles/thinkpad_dual_sodimm --llm gemini --allow-remote --auto-elevate
```
You can also specify `--model gemini-4-argon` or `--api-key "..."` directly, and inspect what fields were scrubbed anytime using `/privacy`.

#### C. Zero-Dependency Offline Demo (`--llm mock`) & Diagnostic Dump
```bash
# Interactive Virtual Laptop REPL on Windows or Linux (no model server required)
PYTHONPATH=src python -m hwqa.cli --snapshot tests/fixtures/profiles/thinkpad_dual_sodimm --llm mock --auto-elevate

# Single-turn JSON output
PYTHONPATH=src python -m hwqa.cli --snapshot tests/fixtures/profiles/thinkpad_dual_sodimm --llm mock --auto-elevate --once "Can I add more RAM, and how much?" --json

# Zero-LLM full hardware snapshot JSON
PYTHONPATH=src python -m hwqa.cli --snapshot tests/fixtures/profiles/minimal_alpine_container --inspect-json
```

### Interactive Slash Commands
- `/evidence` — table of collected `FactRecord` items, confidence levels, sources, and privilege tiers.
- `/privacy` — active privacy mode, LLM endpoint, and redaction audit count.
- `/refresh` — clear session topology/telemetry caches.
- `/export <path.json|md>` — save hardware profile and Q&A history.
- `/elevate [ask|on|off]` & `/citations [on|off]` — toggle elevation prompting and inline provenance tags.

---

## 6. Installation, Linux Helper Setup & Multi-Distro Testing

### Local Python Setup
```bash
pip install --no-build-isolation --no-deps -e .
```
*(Or run directly from source with `PYTHONPATH=src python -m hwqa.cli`.)*

### Optional Tier-1 Privileged Helper (Linux)
```bash
sudo install -m 0755 -o root -g root bin/hwqa-priv-probe /usr/local/libexec/hwqa-priv-probe
# Polkit policy for pkexec:
sudo install -m 0644 packaging/org.hwqa.probe.policy /usr/share/polkit-1/actions/
# Optional least-privilege systemd unit (CAP_DAC_READ_SEARCH) & sudoers example:
#   packaging/hwqa-probe.service
#   packaging/hwqa-sudoers.example
```

### Virtual Laptop Profiles & Test Suites

| Profile | Simulated Environment & Tested Edge Cases |
| :--- | :--- |
| [`thinkpad_dual_sodimm`](tests/fixtures/profiles/thinkpad_dual_sodimm) | Dual SO-DIMM (`1/2` used, `64 GiB` max -> `32 GiB` max addition), iGPU UMA carve-out, LUKS2+LVM root on PCIe Gen4 NVMe |
| [`ultrabook_soldered_lpddr5`](tests/fixtures/profiles/ultrabook_soldered_lpddr5) | Soldered `Row of chips` LPDDR5 where SMBIOS max capacity must not trigger false upgrade advice |
| [`optimus_dual_gpu`](tests/fixtures/profiles/optimus_dual_gpu) | Hybrid `8 GiB` soldered + `1` empty SO-DIMM (Flex Mode) + sleeping NVIDIA dGPU in `D3cold` |
| [`arm64_devicetree`](tests/fixtures/profiles/arm64_devicetree) | `aarch64` without SMBIOS/`dmidecode`: big-endian `/proc/device-tree/memory@0/reg` + heterogeneous `cpu_capacity` |
| [`minimal_alpine_container`](tests/fixtures/profiles/minimal_alpine_container) | Zero GNU tools (`lscpu`/`lsblk`/`lspci`/`dmidecode` missing), Docker cgroup CPU quota, pure `/proc` + `/sys` fallback |
| [`unprivileged_denied`](tests/fixtures/profiles/unprivileged_denied) | Tier-1 denied under kernel lockdown `[integrity]`: partial `/proc/meminfo` answer + honest abstention on slots |

```bash
# Run unit, security/adversarial, integration, and 8-case Virtual Laptop eval suite
python -m unittest discover -s tests -p "test_*.py" -v

# Live Linux container test matrix (Ubuntu full CLI vs. bare Alpine BusyBox)
docker build -f packaging/docker/Dockerfile.ubuntu -t hwqa-ubuntu . && docker run --rm hwqa-ubuntu
docker build -f packaging/docker/Dockerfile.alpine -t hwqa-alpine . && docker run --rm hwqa-alpine
```

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the complete trust-boundary and attack-mitigation analysis.
