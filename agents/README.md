# PQCanary Live Runtime Cryptographic Telemetry & Enforcement Agents

PQCanary keeps all Rust crates (`pqcanary-core`, `pqcanary-cli`, `pqcanary-mcp`, `pqcanary-app`) strictly `#![forbid(unsafe_code)]`. Real native runtime cryptographic instrumentation lives cleanly in this standalone `agents/` workspace and feeds structured JSONL telemetry directly into `pqcanary telemetry-ingest` (alias `pqcanary telemetry`) and `POST /runtime/ingest`.

## 1. Native `LD_PRELOAD` Agent (`agents/native-preload/`)

Zero-header-dependency POSIX C shared library intercepting live OpenSSL 3.x / 1.1 calls (`EVP_MD_fetch`, `EVP_CIPHER_fetch`, `EVP_PKEY_CTX_new_from_name`, `EVP_SIGNATURE_fetch`, `EVP_KEM_fetch`, `EVP_KEYMGMT_fetch`, `EVP_MAC_fetch`, `EVP_KDF_fetch`, `EVP_get_digestbyname`, `EVP_get_cipherbyname`, `SSL_CTX_set1_groups_list`, `SSL_set1_groups_list`, `SSL_CTX_ctrl(SET_GROUPS_LIST)`, `SSL_ctrl(SET_GROUPS_LIST)`, `SSL_CTX_set_cipher_list`, `SSL_set_cipher_list`, `SSL_CTX_set_ciphersuites`, `SSL_set_ciphersuites`).

```bash
make -C agents/native-preload
PQCANARY_TRACE_FILE=/tmp/openssl_trace.jsonl \
  LD_PRELOAD=$(pwd)/agents/native-preload/libpqcanary_preload.so \
  openssl dgst -md5 /dev/null

# Optional active TLS hybrid PQC enforcement override:
PQCANARY_ENFORCE_GROUPS="X25519MLKEM768:SecP256r1MLKEM768:X25519" \
PQCANARY_TRACE_FILE=/tmp/openssl_trace.jsonl \
  LD_PRELOAD=$(pwd)/agents/native-preload/libpqcanary_preload.so \
  ./your-tls-service

# Ingest empirical runtime telemetry into PQCanary CBOM / QRAMM:
pqcanary telemetry-ingest /tmp/openssl_trace.jsonl --cbom runtime.cbom.json
```

## 2. JVM Agent (`agents/jvm-agent/`)

Zero-dependency Java 14–21+ `premain` / `agentmain` agent auditing live registered JCA/JCE providers (`Cipher`, `MessageDigest`, `KeyPairGenerator`, `Signature`, `KeyAgreement`, `KEM`, `SSLContext`, `Mac`, `SecretKeyFactory`), default TLS protocols/cipher suites, **live JDK Flight Recorder (`jdk.SecurityProviderService` and `jdk.TLSHandshake`) runtime cryptographic call interception** on a non-blocking daemon thread, and optional `PQCANARY_JVM_ENFORCE_GROUPS` enforcement (`jdk.tls.namedGroups`).

```bash
make -C agents/jvm-agent
java -javaagent:$(pwd)/agents/jvm-agent/pqcanary-agent.jar=/tmp/jvm_trace.jsonl -jar app.jar
pqcanary telemetry-ingest /tmp/jvm_trace.jsonl
```

## 3. Linux Kernel TC eBPF TLS 1.3 PQC Sensor & Userspace Collector (`agents/ebpf-tls/`)

Kernel-space TC classifier (`pqcanary_ebpf_tls.o`, `bpf_skb_load_bytes` + branchless bitmasks) inspecting live Ethernet (including stacked 802.1Q/802.1AD VLANs), IPv4, and IPv6 TCP TLS 1.3 `ClientHello` and `ServerHello` (including HelloRetryRequest) handshakes for IANA PQC/Hybrid NamedGroup wire IDs (`0x11EC` `X25519MLKEM768`, `0x11EB` `SecP256r1MLKEM768`, `0x11ED` `SecP384r1MLKEM1024`, `0x11EE` `curveSM2MLKEM768`, `0x6399`/`0x639A`, `0x0200..0x0202`), paired with the zero-dependency standalone C userspace ringbuf collector daemon (`pqcanary-ebpf-collector`, raw Linux `BPF_MAP_TYPE_RINGBUF` mmap + `epoll_wait`, no `libbpf-dev` required) streaming unified PQCanary JSONL telemetry.

Requires Linux 5.8+, `clang` with BPF target, and `CAP_BPF` + `CAP_NET_ADMIN` to attach:

```bash
make -C agents/ebpf-tls

# Attach TC classifier and stream live TLS 1.3 PQC handshakes to JSONL:
sudo ./agents/ebpf-tls/pqcanary-ebpf-collector \
  --attach eth0 \
  --obj agents/ebpf-tls/pqcanary_ebpf_tls.o \
  --out /var/log/pqcanary_ebpf.jsonl

# Offline ringbuf ABI & JSONL verification (no root required):
./agents/ebpf-tls/pqcanary-ebpf-collector --self-test

# Ingest into PQCanary CBOM / QRAMM:
pqcanary telemetry-ingest /var/log/pqcanary_ebpf.jsonl --cbom ebpf.cbom.json
```

## 4. Native Windows CNG / CryptoAPI / Schannel DLL Agent (`agents/windows-agent/`)

Zero-third-party-dependency Win32/Win64 DLL patching the host executable's PE Import Address Table (`IMAGE_IMPORT_DESCRIPTOR`) on `DLL_PROCESS_ATTACH` (with DLL pinning and `SRWLOCK`-synchronized handle caching) to intercept `BCryptOpenAlgorithmProvider`, `BCryptCloseAlgorithmProvider`, `BCryptGenerateKeyPair`, `CryptCreateHash`, and `AcquireCredentialsHandleW` with Win32 TLS re-entrancy guards, emitting unified PQCanary JSONL records to `PQCANARY_TRACE_FILE`.

```bash
# Cross-compile from Linux with MinGW-w64:
make -C agents/windows-agent

# Or compile natively on Windows with MSVC:
cl /O2 /LD /W4 /WX agents/windows-agent/pqcanary_win_agent.c /link /OUT:pqcanary_win_agent.dll
```


