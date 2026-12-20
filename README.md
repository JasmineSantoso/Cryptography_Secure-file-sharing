# Secure File Sharing System

A Java Swing desktop application for securely sharing files with specific recipients. Files are encrypted using AES-256-GCM, the session key is encrypted using RSA-OAEP, and the sender signs the file's SHA-256 hash. The recipient opens the `.sfs` package using their private key and the sender's public key.

## Student Information

- **Name:** Jasmine Aulia Santoso
- **Student ID:** F1D02410010
- **Course:** Cryptography and Information Security
- **Study Program:** Informatics Engineering, University of Mataram

## Objectives

To build and evaluate a file-sharing prototype that provides file confidentiality, tamper detection, and sender authentication through hybrid cryptography.

## Features

- Generate RSA-2048 key pairs and save them in PEM format.
- Encrypt files for a recipient's public key into an `.sfs` package.
- Sign the file's SHA-256 hash using the sender's private key.
- Decrypt packages and verify GCM authentication, the file hash, and the sender's signature before moving the output to the destination folder.
- Display operation progress and status in the GUI.

## Architecture and Data Flow

![Flowchart](assets/flowchart.png)

The sender shares the `.sfs` file and provides their public key to the recipient through a trusted channel. The recipient needs the `.sfs` file, their private key, and the sender's public key whose authenticity has been confirmed. This prototype has no server or network transfer protocol; the package is transferred outside the application.

## Algorithms and Parameters

| Purpose | Algorithm / parameters | Notes |
|---|---|---|
| File encryption | `AES/GCM/NoPadding`, 256-bit key, random 96-bit IV, 128-bit tag | The package header is included as AAD. |
| Session key wrapping | `RSA/ECB/OAEPPadding`, RSA-2048, OAEP SHA-256, MGF1-SHA-256 | Recipient public key for encryption; recipient private key for decryption. |
| Integrity check | SHA-256 | The file hash is stored in the header and compared after decryption. |
| Sender signature | `SHA256withRSA` | The sender's private key signs the hash; the sender's public key verifies it. |

A new AES key and IV are generated randomly for each encryption operation. GCM authenticates the ciphertext and AAD. The implementation writes decrypted data to a temporary file and moves it to the final location only after verification succeeds.

## Prerequisites

- JDK 11 or later (`javac` and `java`).
- No external libraries; the application uses the Java Standard Library and Swing.
- A desktop operating system that supports Java Swing.

## Installation and Running

From the project root, compile the application and test code:

```bash
javac -d out src/crypto/*.java src/ui/*.java src/Main.java tests/SecurityAndBenchmarkTest.java
```

Run the GUI application:

```bash
java -cp out Main
```

## Configuration

`.env.example` provides example directory values:

```text
DEFAULT_KEY_DIR=./keys
DEFAULT_OUTPUT_DIR=./decrypted
```

The application does not currently read a `.env` file automatically. Select the key and output directories using the GUI dialogs. Store private keys in a location accessible only to their owner, and do not upload private keys or packages containing personal data to the repository.

## User Manual

### 1. Generate keys

1. Open the **Key Management** tab.
2. Enter the key owner's name and choose a storage folder.
3. Click **Generate RSA-2048 Key Pair**.
4. Share only the `*_public.pem` file. Keep the `*_private.pem` file secure and do not share it.

### 2. Encrypt and share a file

1. Open the **Encrypt & Share** tab.
2. Select the original file, the recipient's public key, the sender's private key, and the output `.sfs` location.
3. Click **Encrypt & Sign (.sfs)**.
4. Send the `.sfs` package to the recipient. Make sure the recipient obtains the sender's public key through a trusted channel so the sender's identity can be verified.

### 3. Decrypt and verify

1. Open the **Decrypt & Verify** tab.
2. Select the `.sfs` package, the recipient's private key, the verified sender public key, and an output folder.
3. Click **Decrypt & Verify**.
4. If authentication or verification fails, the application rejects the output. On success, the saved file location, hash, and signature status are displayed.

## Testing and Results

Compile and run the tests from the project root:

```bash
javac -d out src/crypto/*.java src/ui/*.java src/Main.java tests/SecurityAndBenchmarkTest.java
java -cp out SecurityAndBenchmarkTest
```

The tests cover normal encryption/decryption, an incorrect recipient private key, ciphertext tampering, header/AAD tampering, and an incorrect sender public key. The benchmark measures encryption and decryption of 1 MB, 10 MB, and 50 MB files over five repetitions. Results are written to `results/security_test_report.txt` and `results/benchmark_results.csv`.

Run the tests in the environment you plan to report and include the actual output files. The test report records the OS, architecture, Java version, and CPU core count. Include other relevant test conditions when discussing the results. Do not report benchmark figures before actually running the tests.

## Program Output
The program output are in the `docs/` folder.

## Threat Model and Security Limitations

**Protected assets:** file contents and the authenticity of the signing sender. **Threats addressed:** an attacker without the recipient's private key trying to read the file, ciphertext/header modification, and signature forgery using a different sender key.

- Public keys are not certified through a PKI/CA. If the sender's public key is exchanged over an untrusted channel, the application cannot prevent a man-in-the-middle attack or key substitution. Verify public keys through a trusted channel.
- Newly generated private keys are stored in the password-protected .sfskey format.
- Legacy unencrypted PEM private keys are still supported for backward compatibility.
- Unencrypted PEM files are less secure than .sfskey files.
- The prototype does not provide network delivery, user authentication, key revocation, or secure key storage.
- Metadata such as the file name and package size is not fully concealed; the file name is included in the package header.
- This application is intended for academic demonstration and is not a substitute for an audited file-sharing system.

## Project Structure

```text
src/       Java application source code
  crypto/  Cryptographic services and key management
  ui/      Java Swing user interface
tests/     Security tests and benchmark
examples/  Sample plaintext
results/   Test reports and benchmark results after tests are run
docs/      Additional documentation and diagrams
```

## AI Assistance Disclosure

AI assistance (Gemini & ChatGPT) was used as a supporting tool during the development of this project, primarily for exploring implementation approaches, refining code structure, and preparing documentation. The author independently reviewed, modified, and implemented the code, conducted testing, and validated the results to ensure the accuracy and reliability of the final implementation.
