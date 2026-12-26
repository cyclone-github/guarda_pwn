[![Readme Card](https://github-readme-stats-fast.vercel.app/api/pin/?username=cyclone-github&repo=guarda_pwn&theme=gruvbox)](https://github.com/cyclone-github/guarda_pwn/)

[![GitHub issues](https://img.shields.io/github/issues/cyclone-github/guarda_pwn.svg)](https://github.com/cyclone-github/guarda_pwn/issues)
[![License](https://img.shields.io/github/license/cyclone-github/guarda_pwn.svg)](LICENSE)
[![GitHub release](https://img.shields.io/github/release/cyclone-github/guarda_pwn.svg)](https://github.com/cyclone-github/guarda_pwn/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/cyclone-github/guarda_pwn.svg)](https://pkg.go.dev/github.com/cyclone-github/guarda_pwn)
[![CI](https://github.com/cyclone-github/guarda_pwn/actions/workflows/deps-ci.yml/badge.svg?branch=main)](https://github.com/cyclone-github/guarda_pwn/actions/workflows/deps-ci.yml)

# guarda_pwn - Cyclone's Guarda Wallet Decryptor

A multithreaded password recovery tool written in Go to recover and decrypt Guarda wallet backup files.

Guarda wallet backups supported by this tool are encrypted using CryptoJS AES-256-CBC with OpenSSL-compatible key derivation.

- Contact me at https://forum.hashpwn.net/user/cyclone if you need help recovering your Guarda wallet password or seed phrase.

## Installation

Guarda Wallet Decryptor can be compiled from source code using Go.

### Option 1: Download the latest release

Download: https://github.com/cyclone-github/guarda_pwn/releases/latest

The current release is available as a source code archive.

### Option 2: Install the latest stable release using Go

If you have Go installed, the following command will automatically download, compile and install the latest stable release of guarda_pwn.

```bash
go install -trimpath -ldflags="-s -w" github.com/cyclone-github/guarda_pwn@latest
```

### Option 3: Install the latest development version using Go

If you want the newest features and improvements before they are officially released, use the following command to download, compile and install guarda_pwn directly from the repository's main branch.

```bash
go install -trimpath -ldflags="-s -w" github.com/cyclone-github/guarda_pwn@main
```

### Features:

- Guarda wallet backup password recovery
- Base64-encoded wallet backup support
- CryptoJS AES-256-CBC decryption
- PBKDF2-SHA1 key derivation
- OpenSSL EVP_BytesToKey compatibility
- Multithreaded CPU password recovery
- Configurable CPU thread count
- Configurable status update interval
- Wordlist-based password recovery
- Displays recovered passwords and decrypted wallet data

### Decryptor Example Usage:

```
./guarda_pwn.bin -h guarda-wallet.txt -w wordlist.txt

 ------------------------------------
| Cyclone's Guarda Wallet Decryptor  |
 ------------------------------------

Hash file:      guarda-wallet.txt
Valid Hashes:   1
CPU Threads:    16
Wordlist:       wordlist.txt
Working...

Password:       'Cyclone!'
Decrypted:      {...}
```

### Usage Examples:

| Usage | Command Line |
|---|---|
| Recover a Guarda wallet password | `./guarda_pwn.bin -h guarda-wallet.txt -w wordlist.txt` |
| Specify CPU threads and status interval | `./guarda_pwn.bin -h guarda-wallet.txt -w wordlist.txt -t 16 -s 10` |
| Display version information | `./guarda_pwn.bin -version` |
| Display help menu | `./guarda_pwn.bin -help` |

### Supported Options:

| Flag | Description |
|---|---|
| -w | Input wordlist |
| -h | Hash file containing the Base64-encoded Guarda wallet backup |
| -t | Number of CPU threads |
| -s | Status update interval in seconds |
| -version | Displays version information |
| -help | Displays help menu |

### Guarda Wallet Backup Format:

Guarda wallet backups supported by this tool are Base64-encoded OpenSSL AES-encrypted blobs.

Example:

```
U2FsdGVkX19VhMBP5C1hK9....
```

The backup format uses PBKDF2-SHA1 and OpenSSL EVP_BytesToKey (MD5) for key derivation, followed by AES-256-CBC encryption.

The resulting encryption key and initialization vector (IV) are used to decrypt the wallet backup.

### Compile from source:

If you want the latest features and improvements, you can compile guarda_pwn directly from source code.

Requirements:

- Git
- Go (see [go.mod](go.mod) for the minimum required Go version)

Clone the repository:

```bash
git clone https://github.com/cyclone-github/guarda_pwn.git
cd guarda_pwn
```

Compile the binary:

```bash
go build -trimpath -ldflags="-s -w" .
```

To compile and install the binary to your Go binary directory:

```bash
go install -trimpath -ldflags="-s -w" .
```

Compile from source code how-to:

- https://github.com/cyclone-github/scripts/blob/main/intro_to_go.txt

### Related Projects:

- [phantom_pwn](https://github.com/cyclone-github/phantom_pwn) - Phantom wallet vault extractor and decryptor
- [metamask_pwn](https://github.com/cyclone-github/metamask_pwn) - MetaMask wallet vault extractor and decryptor
- [trustwallet_pwn](https://github.com/cyclone-github/trustwallet_pwn) - CPU and GPU TrustWallet vault recovery tools
- [atomic_pwn](https://github.com/cyclone-github/atomic_pwn) - Atomic wallet vault extractor and decryptor
- [solflare_pwn](https://github.com/cyclone-github/solflare_pwn) - Solflare wallet vault extractor and decryptor

### References:

- Guarda Wallet: https://guarda.com/
- CryptoJS: https://github.com/brix/crypto-js
- OpenSSL: https://openssl.org/

### License:

GNU General Public License v2.0.
- See [LICENSE](LICENSE) for licensing information.
- Do not plagiarize, remove copyright notices, claim my work as your own, or redistribute any content in violation of the GPL v2.0 License.

If you found guarda_pwn to be helpful, please consider giving this repository a star!
