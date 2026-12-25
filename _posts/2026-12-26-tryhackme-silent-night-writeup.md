---
title: "TryHackMe: Silent Night Writeup"
date: 2026-12-26 00:00:00 +0530
categories: [Writeups, TryHackMe]
tags: [tryhackme, forensics, volatility, wireshark, dll-sideloading, rsa, tls]
---

- **Category:** Forensics, **Difficulty:** Hard, **Points:** 120
- **Evidence:** `memory.mem` (5.5 GB), `capture.pcapng` (17 MB)
- **Tools (all on the lab VM):** Volatility 3, tshark, Python 3.12, pefile

**Flag:** `THM{REDACTED}`

## Summary

The flag is split across the two pieces of evidence.

1. **Memory:** `DepotView.exe` loads a fake `version.dll`. The DLL XORs a hidden blob with the environment variable `DEPOT_SESSION`, giving a "depot token". This is the first half of the flag.
2. **Network:** the laptop contacted `silent-night.thm` over TLS. The server's RSA key uses two primes that are almost equal, so it can be factored and the session decrypted. The reply holds an RC4-encrypted value.
3. **Together:** the depot token is the RC4 key. Decrypting the value gives the second half.

## 1. Find the program that does not belong

```
python vol.py -q -f memory.mem windows.pstree
```

One process stands out among Edge, OneDrive and FTK Imager:

| Field | Value |
|---|---|
| Process | `DepotView.exe` |
| PID | 8844 |
| Started | 2026-11-25 14:15:19 UTC |
| Path | `C:\Users\clara.frost\AppData\Local\CypherCreek\DepotView\DepotView.exe` |

It runs from a user-writable folder and is not a known product.

## 2. Extract it and spot the fake DLL

```
python vol.py -q -o out -f memory.mem windows.dumpfiles --pid 8844
```

The output includes **two** different `version.dll` images. A process normally needs only the Windows one. Comparing strings:

- One is the genuine Microsoft library (`version.pdb`, `VerInstallFileW`, many API sets).
- The other is tiny (624 bytes of code). It exports only `GetFileVersionInfoSizeW`, `GetFileVersionInfoW` and `VerQueryValueW`, and contains the string `DEPOT_SESSION`.

This is **DLL side-loading / proxying**: a fake library is loaded under a trusted name, passes normal calls to the real one, and adds hidden behaviour.

`DepotView.exe` itself contains the text `Depot server: silent-night.thm`, which is the lead for the network side.

## 3. Reverse the fake DLL

The code is small enough to read from a hex dump. The hooked `VerQueryValueW` does this:

1. Compares the requested name with `\StringFileInfo\040904b0\DepotToken`.
2. If it does not match, forwards the call to the real function.
3. If it matches, reads `DEPOT_SESSION` with `GetEnvironmentVariableA`.
4. XORs a 23-byte blob at offset `0x20b0` with that value, repeating the key.
5. Returns the result as the "version string".

The key instructions:

```
idiv r8d                    ; i % len(key)
movzx eax, [rsp+rdx+0x20]   ; key[i % len(key)]
xor  al, [r10+rcx]          ; ^ blob[i]
mov  [r9+rcx], al           ; token[i]
cmp  rcx, 0x17              ; 23 bytes
```

Blob:

```
17 0b 7a 3d 79 5c 76 6d 0f 1c 5e 59 30 6c 0b 03 44 19 6a 04 2b 01 1e
```

## 4. Get the session key and decode the token

```
python vol.py -q -f memory.mem windows.envars | sls depot_
```

`DEPOT_SESSION = CC7F-4E2A-91D3`

```python
blob = bytes.fromhex("170b7a3d795c766d0f1c5e59306c0b0344196a042b011e")
key  = b"CC7F-4E2A-91D3"
token = bytes(b ^ key[i % len(key)] for i, b in enumerate(blob))
# b'[first half redacted]'
```

That is the first half of the flag.

## 5. Find the server

Search the capture for the hostname (the hex is "silent"):

```
tshark -r capture.pcapng -Y "frame contains 73:69:6c:65:6e:74"
```

| Frame | Direction | Content |
|---|---|---|
| 14238 | 10.0.0.15 -> 192.168.1.141 | Client Hello, SNI `silent-night.thm` |
| 14240 | 192.168.1.141 -> 10.0.0.15 | Server Hello, Certificate, Server Hello Done |
| 14241 | 10.0.0.15 -> 192.168.1.141 | Client Key Exchange |
| 14243-14244 | both ways | Encrypted application data |

Two weaknesses are visible:

- Cipher suite `0x009c` (`TLS_RSA_WITH_AES_128_GCM_SHA256`) with **no Server Key Exchange** message. It uses plain RSA key exchange, so there is no forward secrecy. Whoever has the server's private key can decrypt the recording.
- The self-signed certificate ("Cypher Creek Supply Depot") has only a **1024-bit** RSA key.

## 6. Break the RSA key

I first searched DepotView's memory for the private primes and found nothing. I then tried **Fermat factorisation**, which is fast when the two primes are close together:

```python
import math
a = math.isqrt(n) + 1
s = math.isqrt(a*a - n)     # a*a - n is a perfect square on the first try
p, q = a - s, a + s
assert p * q == n
d = pow(65537, -1, (p-1)*(q-1))
```

It worked on the very first candidate.

## 7. Decrypt the TLS session

This tshark version no longer accepts the old `tls.keys_list` option. Instead, decrypt the pre-master secret from the Client Key Exchange and write a key log file:

```python
m = pow(int.from_bytes(encrypted_pms), d, n).to_bytes(128)
# starts 00 02 ... and ends 00 03 03 ..., so the padding is valid
line = "PMS_CLIENT_RANDOM " + client_random.hex() + " " + m[-48:].hex()
```

```
tshark -r capture.pcapng -o tls.keylog_file:C:\o\k -Y "ip.addr==192.168.1.141 and http" -x
```

The server's reply:

```json
{"depot": "Cypher Creek Supply Depot", "manifest": "2.3", "cipher": "rc4",
 "key": "depot token", "encoding": "hex",
 "sealed": "dc1d91063867819b6ed4940a6eba2dede7b7a87c35058190"}
```

## 8. Put the pieces together

The manifest says the RC4 key is the depot token from step 4:

```python
def rc4(key, data):
    S, j, out = list(range(256)), 0, b""
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    for x in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out += bytes([x ^ S[(S[i] + S[j]) % 256]])
    return out

rc4(token, bytes.fromhex("dc1d91063867819b6ed4940a6eba2dede7b7a87c35058190"))
# b'[second half redacted]'
```

**Flag:** `THM{REDACTED}`

In CyberChef, use the **RC4** operation with the passphrase `[first half redacted]` (UTF8) and input format Hex.

## Indicators

| Type | Value |
|---|---|
| Process | `DepotView.exe` (PID 8844) |
| Folder | `%LOCALAPPDATA%\CypherCreek\DepotView\` |
| Side-loaded library | fake `version.dll` |
| Environment variable | `DEPOT_SESSION=CC7F-4E2A-91D3` |
| Server | `silent-night.thm`, 192.168.1.141:443 |

## What was not confirmed

- **Which process opened the TLS connection.** `windows.netscan` did not finish on the lab VM. The link to DepotView comes from the hostname inside the program and from its token decrypting the server's reply.
- **The fake DLL's folder on disk.** It is presumably next to `DepotView.exe`, as side-loading requires, but I did not see its full path.

## Lessons

- A system DLL loaded twice in one process is a strong sign of side-loading.
- Environment variables can hold keys. Always check `windows.envars`.
- RSA primes must be random and far apart. Close primes make any key size breakable.
- Ephemeral key exchange (ECDHE) would have protected this recording even after the key was broken.
