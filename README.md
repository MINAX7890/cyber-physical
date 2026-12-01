# Software Secure Boot and Root-of-Trust Simulation

This project simulates the cryptographic checks a secure bootloader performs before it allows firmware to run. A vendor key signs a mock firmware image. The bootloader allows execution only when the RSA-PSS signature over the image's SHA-256 digest is valid. A modified image is rejected and the boot stops with `BOOT HALTED`.

No embedded board is required. The "device" is this Python program.

## Objectives

- Generate an RSA-2048 key pair and protect the private key.
- Build a mock firmware binary, hash it with SHA-256, and sign that hash.
- Simulate bootloader verification with the public key as the Root of Trust.
- Show that modified firmware, a wrong key, a missing signature, and a corrupted signature all stop the boot.

## Project layout

```
cyber_physical/
├── main.py                     Terminal menu and --test entry point
├── app.py                      SecureBoot Guardian desktop application
├── gui/                        Desktop pages; they call the modules in src/
├── requirements.txt            Tested Python dependencies
├── pytest.ini                  Pytest configuration
├── src/                        Application source
│   ├── keygen.py               RSA key generation and PEM loading
│   ├── firmware.py             Mock firmware image and signing
│   ├── bootloader.py           Verification stages and boot decision
│   ├── tamper.py               One-byte firmware modification
│   ├── security_tests.py       Five required security tests
│   ├── menu.py                 Interactive menu
│   ├── crypto_common.py        Shared SHA-256 and RSA-PSS parameters
│   ├── paths.py                Folder locations
│   └── logutil.py              Security log writer
├── tests/test_secure_boot.py   Automated pytest checks
├── firmware/                   Original and modified binaries
├── keys/                       Public key, encrypted private key, passphrase
├── signatures/                 Signature, digest record, corrupted signature
├── logs/                       Security log, test report, saved terminal output
└── documentation/
    ├── PROJECT_REPORT.md       Full project report
    └── ARCHITECTURE.md         Architecture, formats, and diagram
```

## Installation

These commands were run on Windows with Python 3.14.3. Run them from the project directory.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

On macOS or Linux the virtual environment paths are `.venv/bin/python` and `.venv/bin/pip`.

## Execution

Desktop application:

```powershell
.\.venv\Scripts\python.exe app.py
```

The window title is SECUREBOOT GUARDIAN. Use the sidebar for the dashboard, keys, firmware, secure boot, attack simulation, logs, and the project explanation. The buttons call the same Python functions as the command-line menu. A blocked boot is shown as `BOOT BLOCKED`; the bootloader's own decision remains `BOOT HALTED`.

Interactive menu:

```powershell
.\.venv\Scripts\python.exe main.py
```

Menu choices:

1. Generate RSA keys.
2. Generate mock firmware.
3. Sign firmware.
4. Verify firmware.
5. Simulate firmware modification.
6. Run all security tests.
7. Exit.

Run the five security tests without the menu:

```powershell
.\.venv\Scripts\python.exe main.py --test
```

Individual modules:

```powershell
.\.venv\Scripts\python.exe -m src.keygen
.\.venv\Scripts\python.exe -m src.firmware
.\.venv\Scripts\python.exe -m src.bootloader
.\.venv\Scripts\python.exe -m src.tamper
.\.venv\Scripts\python.exe -m src.security_tests
```

Signing is available from menu option 3. `python -m src.bootloader` verifies `firmware/firmware.bin`. It exits with code 0 when the decision is `BOOT ALLOWED` and code 1 when the decision is `BOOT HALTED`.

## Testing

```powershell
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe main.py --test
```

Pytest covers the image layout, encrypted private key, tamper offset, the five boot decisions, and an empty signature. `main.py --test` prints every boot stage and writes `logs/test_results.txt`.

## Results from this machine

Pytest: **6 passed**.

Security tests: **5/5 passed** (report time 2026-12-01 19:45:03 UTC).

| Test | Input | Decision |
| --- | --- | --- |
| 1 | Original firmware + correct signature | BOOT ALLOWED |
| 2 | Modified firmware + original signature | BOOT HALTED |
| 3 | Original firmware + incorrect public key | BOOT HALTED |
| 4 | Missing signature | BOOT HALTED |
| 5 | Corrupted signature | BOOT HALTED |

The mock firmware is deterministic. Its SHA-256 digest is:

```
8c489b4cf4e495dd7a80f75f6bcc60e959f033a852085d923933bbb101ac6f52
```

The modified image changes byte offset 200 from `0x89` to `0x76`. Its digest is:

```
06387e77371f7109d01b8910b2dda847af36f6c5b206434022ccc31fe259421e
```

RSA-PSS uses a random salt, so the signature bytes change each time the image is signed. Verification still succeeds for the image that was just signed. Saved terminal output is in `logs/`.

## Demonstrate it to the professor

1. Start `python main.py`.
2. Choose 1, 2, and 3 to create a key, an image, and a signature.
3. Choose 4. The bootloader prints six stages and `BOOT ALLOWED`, then a short simulated execution log.
4. Choose 5. The program writes `firmware/firmware_modified.bin` and prints `BOOT HALTED`. Point out that the signature file was not changed.
5. Choose 6. All five security tests run and the summary ends with `5/5 tests passed`.
6. Open `keys/private_key.pem` and show the header `ENCRYPTED PRIVATE KEY`. Open `keys/public_key.pem` and explain that only this file is the Root of Trust on the device.
7. Open `logs/test_results.txt` and `documentation/ARCHITECTURE.md` for the written report and the diagram.

Choosing 1 or 2 deletes the previous signature, because that signature no longer belongs to the new key or the new image. Sign again before verifying.

## Further reading

- [Project report](documentation/PROJECT_REPORT.md)
- [Architecture](documentation/ARCHITECTURE.md)
