# stng

[![Latest release](https://img.shields.io/github/v/release/atomdrift-project/stng)](https://github.com/atomdrift-project/stng/releases/latest) [![License](https://img.shields.io/github/license/atomdrift-project/stng)](LICENSE)

`strings(1)` for malware analysis. stng finds plain, encoded and XOR-obfuscated
strings, understands Go and Rust binaries, and flags URLs, IPs, commands and
suspicious paths.

<p align="center"><img src="media/screenshot.png" alt="stng terminal output" width="760"></p>

## Install

With homebrew:

```bash
brew install atomdrift-project/tap/stng
```

With Rust:

```bash
make install
```

## Use

```bash
stng malware.bin              # strings in file order, XOR detection on
stng -i malware.bin           # skip raw-scan noise
stng --json malware.bin       # machine-readable output
stng --xor 0xAB malware.bin   # decode with a known key: 0x/hex: for hex, else text
stng --xorscan malware.bin    # XOR-scan Go binaries too
stng --json samples/          # one {"path", "strings"} JSON object per line
```

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). The test fixtures total about 50 MB;
live malware lives in a separate corpus checkout. Read
[testdata/README.md](testdata/README.md) first.
Security issues: [SECURITY.md](SECURITY.md).

## License

[Apache 2.0](LICENSE)
