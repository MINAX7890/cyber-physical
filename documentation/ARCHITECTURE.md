# Architecture

The simulation has two roles. The **vendor** holds an encrypted RSA private key and produces a firmware image plus a signature. The **device** holds only the matching public key. That public key is the software Root of Trust. The bootloader treats the image and the signature as untrusted input.

```mermaid
flowchart TD
    subgraph vendor [Vendor side]
        K[Generate RSA-2048 key pair]
        K --> PRIV[Encrypted private key PEM]
        K --> PUB[Public key PEM]
        IMG[Build mock firmware]
        IMG --> HASH[SHA-256 digest]
        PRIV --> SIGN[RSA-PSS sign the digest]
        HASH --> SIGN
        SIGN --> SIG[256-byte signature]
    end

    subgraph device [Device bootloader]
        PUB --> S1[1. Load Root of Trust]
        STORED[Firmware file] --> S2[2. Load image]
        S2 --> S3[3. Recompute SHA-256]
        SIGFILE[Signature file] --> S4[4. Load signature]
        S1 --> S5{5. RSA-PSS verify}
        S3 --> S5
        S4 --> S5
        S5 -->|valid| ALLOW[6. BOOT ALLOWED]
        S5 -->|invalid or missing| HALT[6. BOOT HALTED]
    end

    PUB --> S1
    IMG --> STORED
    SIG --> SIGFILE
```

## Verification stages

The bootloader in `src/bootloader.py` always walks the stages in this order. A failed stage stops the boot. Later cryptographic work is skipped when the signature file is missing or empty.

| Stage | What it does | Failure behavior |
| --- | --- | --- |
| 1 | Load the public key used as the Root of Trust and require RSA-2048 | `BOOT HALTED` |
| 2 | Read the firmware bytes from the firmware folder | `BOOT HALTED` |
| 3 | Compute SHA-256 over those exact bytes | Recorded, then verification continues |
| 4 | Read the detached signature | Missing or empty file: `BOOT HALTED` |
| 5 | RSA-PSS verify the stage-3 digest with the stage-1 key | Mismatch: `BOOT HALTED` |
| 6 | Transfer execution only after stage 5 succeeds | `BOOT ALLOWED` or `BOOT HALTED` |

Stage 3 does not read `signatures/firmware.sha256`. That file is a lab record for inspection. An attacker who edited the image and the recorded digest together would still fail stage 5, because the bootloader hashes the image itself.

## Cryptographic parameters

Signing and verification call the same helpers in `src/crypto_common.py`.

| Parameter | Value |
| --- | --- |
| Algorithm | RSASSA-PSS |
| Digest | SHA-256, computed first, then passed as a prehashed value |
| MGF | MGF1 with SHA-256 |
| Salt length | 32 bytes, the SHA-256 digest length |
| RSA key | 2048 bits, public exponent 65537 |
| Signature length | 256 bytes |
| Private key file | PKCS#8 PEM encrypted with `BestAvailableEncryption` (AES-256-CBC) |
| Public key file | SubjectPublicKeyInfo PEM, unencrypted |

The passphrase is stored in `keys/passphrase.txt` so the menu can unlock the private key without asking during a classroom demo. The bootloader never opens that file or the private key.

## Firmware image

`src/firmware.py` builds a deterministic 1186-byte image. It is a stand-in for a device image, not a program the host CPU executes.

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 5 | Magic `FWIMG` |
| 5 | 3 | Version `1.0.0` |
| 8 | 4 | Payload length, big-endian |
| 12 | 32 | Name `demo-boot-fw`, zero padded |
| 44 | 20 | Reserved zeros |
| 64 | 1122 | Banner text plus a 1024-byte calibration table |

After a valid signature, the bootloader parses this header and prints the name, version, payload size, and a fixed simulated entry point `0x08000100`. That printout is the "execution". The payload is not decoded as machine code.

`src/tamper.py` copies the image to `firmware/firmware_modified.bin` and inverts byte 200 (`0x89` becomes `0x76`). That byte sits in the calibration table. The original image and the original signature stay in place.

## Module map

| Module | Requirement | Responsibility |
| --- | --- | --- |
| `src/keygen.py` | Step 1 | Create, encrypt, and load the RSA key pair. Write a second public key for the wrong-key test and discard its private key. |
| `src/firmware.py` | Step 2 | Build the image, compute SHA-256, sign the digest, store the signature. |
| `src/bootloader.py` | Step 3 | Run the six stages and print `BOOT ALLOWED` or `BOOT HALTED`. |
| `src/tamper.py` | Step 4 | Modify one byte, and build the corrupted signature used by test 5. |
| `src/security_tests.py` | Security testing | Rebuild artifacts, run the five cases, write `logs/test_results.txt`. |
| `src/menu.py` | User interface | Numbered terminal menu. |
| `main.py` | Entry point | Menu, or `python main.py --test`. |

Each boot attempt is appended to `logs/security.log`.

## Trust boundary

```mermaid
flowchart LR
    subgraph trusted [Trusted on the device]
        ROT[public_key.pem]
        CODE[bootloader.py]
    end
    subgraph untrusted [Untrusted storage]
        BIN[firmware.bin]
        MOD[firmware_modified.bin]
        SIG[firmware.sig]
        BAD[firmware_corrupted.sig]
    end
    ROT --> CODE
    BIN --> CODE
    MOD --> CODE
    SIG --> CODE
    BAD --> CODE
    CODE --> DEC{signature valid for this image?}
    DEC -->|yes| GO[BOOT ALLOWED]
    DEC -->|no| STOP[BOOT HALTED]
```

The private key stays on the vendor side of the lab. Replacing `keys/public_key.pem` would move the Root of Trust. Test 3 demonstrates the related case: the original signature does not verify under a different public key, so the boot stops.

## Files produced by a successful run

| Path | Role |
| --- | --- |
| `keys/public_key.pem` | Root of Trust installed on the device |
| `keys/private_key.pem` | Encrypted vendor signing key |
| `keys/passphrase.txt` | Lab passphrase for the private key |
| `keys/untrusted_public.pem` | Different RSA-2048 public key used by test 3 |
| `firmware/firmware.bin` | Signed image |
| `firmware/firmware_modified.bin` | Image with one altered byte |
| `signatures/firmware.sig` | Signature over the original digest |
| `signatures/firmware.sha256` | Hex digest for inspection |
| `signatures/firmware_corrupted.sig` | Original signature with one flipped byte |
| `logs/test_results.txt` | Pass/fail table for the five tests |
| `logs/security.log` | Stage-by-stage record of each boot attempt |
