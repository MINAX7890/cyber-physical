# Project Report: Software Secure Boot and Root-of-Trust Simulation

**Course project:** Software Secure Boot and Root-of-Trust Simulation  
**Stack:** Python 3.14.3, cryptography 50.0.2, pytest 9.2.0  
**Date of recorded test run:** 1 December 2026

## 1. Objectives

The project models the cryptographic part of secure boot on an embedded device. The goal is to let firmware run only when a trusted key has signed it, and to stop the boot when that check fails.

The work follows four required steps:

1. Generate an RSA key pair for firmware signing.
2. Create a mock binary and sign its SHA-256 hash.
3. Simulate a bootloader that verifies the digital signature.
4. Inject a modified binary and show that the bootloader halts.

Five security tests then check the allow decision and four halt decisions.

## 2. Root of Trust

A secure boot chain needs a first key that the device already trusts. That key is the Root of Trust. Every later check depends on it. In hardware products the key is often stored in one-time fuses, a boot ROM, or a secure element so that field software cannot replace it.

This simulation uses a software Root of Trust. `keys/public_key.pem` is the key the bootloader loads in stage 1. The matching private key is kept for the vendor who signs images. The bootloader never loads the private key. If the signature was not produced by the corresponding private key, or if the image bytes changed after signing, stage 5 fails and execution does not start.

The Root of Trust here is only as strong as the public-key file and the bootloader program. Section 9 describes that limit.

## 3. RSA key generation

`src/keygen.py` generates an RSA key with a 2048-bit modulus and public exponent 65537. Those are the usual minimum parameters for a firmware-signing key in this kind of lab.

The public key is written as a SubjectPublicKeyInfo PEM (`-----BEGIN PUBLIC KEY-----`). The private key is written as an encrypted PKCS#8 PEM (`-----BEGIN ENCRYPTED PRIVATE KEY-----`). Encryption uses the cryptography library's `BestAvailableEncryption`, which password-protects the key with AES-256-CBC. The lab passphrase is a random value stored in `keys/passphrase.txt`. It is not printed by the menu and it is not written into the security log.

Generating a new key deletes any previous signature. A signature from the old private key would not verify under the new public key, so leaving it in place would make the next boot fail for a confusing reason.

For the wrong-key test, the program generates a second RSA-2048 key, writes only `keys/untrusted_public.pem`, and discards the matching private key.

## 4. SHA-256 hashing

SHA-256 maps the firmware bytes to a 32-byte digest. The same image always produces the same digest. A change of one bit produces a different digest.

The mock image is built from fixed content, so its digest is stable across machines:

```
8c489b4cf4e495dd7a80f75f6bcc60e959f033a852085d923933bbb101ac6f52
```

The image is 1186 bytes: a 64-byte header and a 1122-byte payload. The payload contains a short text banner and a 1024-byte calibration table.

The signer hashes the file, then signs that 32-byte value. The bootloader hashes the file again and verifies the signature against the digest it just computed. It does not trust the digest saved in `signatures/firmware.sha256`. That file exists so a demonstration can show the hash on screen.

## 5. Digital signatures

A signature is evidence that the holder of the private key approved a specific digest. Verification uses the public key. It does not require the private key, and it does not reveal the private key.

The scheme is RSASSA-PSS with these parameters on both the signer and the bootloader:

- message digest: SHA-256
- mask generation function: MGF1 with SHA-256
- salt length: 32 bytes

The signature operation is applied to the precomputed SHA-256 digest. An RSA-2048 signature is 256 bytes and is stored in `signatures/firmware.sig`.

PSS chooses a random salt for each signature. Signing the same image twice produces two different signature files, and both verify. The security tests therefore sign and then verify in the same run. They do not compare the signature to a fixed expected byte string.

## 6. Secure boot verification stages

On each boot attempt the simulated bootloader does the following:

1. **Load the Root of Trust.** Read the RSA public key and accept it only when it is RSA-2048.
2. **Load the firmware image.** Read the bytes from the firmware path. This storage is untrusted.
3. **Compute SHA-256.** Hash the bytes from stage 2.
4. **Load the digital signature.** Read the detached signature. A missing or empty file halts the boot before verification.
5. **Verify RSA-PSS.** Check the signature over the stage-3 digest with the stage-1 key.
6. **Transfer execution or halt.** On success, print `BOOT ALLOWED` and a one-screen execution log parsed from the image header. On failure, print `BOOT HALTED` and do not print that execution log.

The execution log is a simulation. It reports the image name `demo-boot-fw`, version `1.0.0`, the payload size, and the fixed entry address `0x08000100`. The host does not jump to firmware code.

## 7. Implementation methodology

The application is split so each required step is a module with a single job. `src/crypto_common.py` holds the hash and padding rules so the signer and the bootloader cannot drift apart. `src/paths.py` holds the folder layout. `main.py` presents the seven-option menu and also accepts `--test` for a non-interactive run.

The mock firmware is created in memory and written to `firmware/firmware.bin`. Signing unlocks the private key with the passphrase file, signs the digest, and writes the signature. Modification copies the image and inverts one payload byte at offset 200, from `0x89` to `0x76`, which is an XOR with `0xFF`. The modified digest recorded during testing is:

```
06387e77371f7109d01b8910b2dda847af36f6c5b206434022ccc31fe259421e
```

The original signature is left unchanged and is presented to the bootloader together with the modified image. That is the unauthorized-firmware case.

Every decision is printed as a stage list and appended to `logs/security.log`. The five-test runner writes `logs/test_results.txt`.

## 8. Testing results

The tests below were executed in the project virtual environment. No test failed, so no repair cycle was required after the first complete run.

### 8.1 Automated unit and decision tests

Command:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

Result: **6 passed** in about 9 seconds.

| Test | What it checked |
| --- | --- |
| `test_firmware_layout_is_stable` | Magic, version, name, and digest |
| `test_private_key_is_encrypted_pem` | Encrypted PEM header, RSA-2048, exponent 65537 |
| `test_saved_public_key_matches_private_key` | Stored public key matches the private key |
| `test_modified_byte_changes_digest_only_at_the_tamper_offset` | One byte changes and the digest changes |
| `test_five_security_decisions` | The five required boot outcomes |
| `test_bootloader_rejects_empty_signature` | Empty signature file halts the boot |

### 8.2 Required security tests

Command:

```powershell
.\.venv\Scripts\python.exe main.py --test
```

The same five cases also ran from menu option 6. The saved report `logs/test_results.txt` was generated at **2026-12-01 19:45:03 UTC**. Exit code of the test command was 0.

| ID | Case | Expected | Actual | Result |
| --- | --- | --- | --- | --- |
| 1 | Original firmware + correct signature | BOOT ALLOWED | BOOT ALLOWED | PASS |
| 2 | Modified firmware + original signature | BOOT HALTED | BOOT HALTED | PASS |
| 3 | Original firmware + incorrect public key | BOOT HALTED | BOOT HALTED | PASS |
| 4 | Missing signature | BOOT HALTED | BOOT HALTED | PASS |
| 5 | Corrupted signature | BOOT HALTED | BOOT HALTED | PASS |

**5/5 tests passed.**

Observed details:

- Test 1 loaded `keys/public_key.pem`, hashed `firmware/firmware.bin` (1186 bytes) to `8c489b4c…ac6f52`, accepted the 256-byte signature, and printed the simulated execution log.
- Test 2 loaded `firmware/firmware_modified.bin`. The digest changed to `06387e77…59421e`. RSA-PSS verification failed. The program printed `BOOT HALTED` and the line `Firmware execution was not started.`
- Test 3 used the original image and the original signature with `keys/untrusted_public.pem`. Verification failed and the boot halted.
- Test 4 looked for `signatures/missing_firmware.sig`, reported the file as missing, skipped verification, and halted.
- Test 5 used `signatures/firmware_corrupted.sig`, a copy of the real signature with one byte inverted. Verification failed and the boot halted. `signatures/firmware.sig` was left valid, which is why test 1 can still pass in the same run.

Direct checks of the bootloader module matched those decisions: `python -m src.bootloader` exited 0 with `BOOT ALLOWED`. A verification of the modified image returned `BOOT HALTED`.

The interactive menu was driven through options 1, 2, 3, 4, 5, 6, and 7. Option 4 allowed the original image. Option 5 halted on the modified image. Option 6 reported 5/5 passed. The transcript is `logs/terminal_menu_output.txt`.

## 9. Security limitations

This is a teaching simulation of the cryptographic decision, not a complete secure-boot product.

- The Root of Trust is a PEM file on the same computer as the bootloader. Whoever can replace `keys/public_key.pem` and the bootloader script can choose a new trust anchor. A device Root of Trust is placed in boot ROM or fuses so the application cannot do that.
- The private-key passphrase is stored in `keys/passphrase.txt` so the lab can run without a prompt. A vendor key belongs in a hardware security module, with the passphrase or PIN entered by an operator and not stored beside the key.
- There is no anti-rollback counter. An attacker who obtains an older, correctly signed image can still pass the signature check.
- There is no certificate chain, key identifier, or expiration date. The device trusts exactly one public key.
- There is no secure update protocol, A/B slot, or measured-boot log.
- The firmware is a synthetic binary. The execution step prints header fields. It does not prove that a real microcontroller would start at the signed entry point.
- RSA-PSS signatures are randomized. Two signature files for the same image will not be byte-for-byte equal, even though both are valid.

## 10. Future improvements

A follow-on project can add a hardware trust anchor, such as a TPM or a secure element, and store the public key hash in one-time memory. A version counter checked together with the signature would block rollback. A short certificate chain would allow the device to accept a product key that was itself signed by a vendor root. An A/B update flow could keep the previous signed image if the new signature fails. None of those features are required for the four steps in this assignment, and they are left out so the verification path stays easy to demonstrate.

## 11. Conclusion

The program generates a protected RSA-2048 signing key, signs the SHA-256 digest of a mock firmware image, and runs a six-stage bootloader. A valid image and signature produce `BOOT ALLOWED`. A one-byte change to the image, a different public key, a missing signature, and a damaged signature each produce `BOOT HALTED` and the firmware execution log is not printed. The recorded run passed all five security tests and the six pytest checks.
