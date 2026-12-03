# Test fixtures

Executables built from source or taken from benign software, stored
gzip-compressed so that nothing in a checkout is directly executable.

Live malware is not kept in this repository. Tests that need it read it
from a separate corpus checkout, `$HOSTILE_CORPUS/stng/`, where `HOSTILE_CORPUS`
defaults to `../hostile-corpus` beside this repository; its `README.md`
records each sample's SHA-256 and origin. Without the corpus those tests
print `skipping <test>: <path> not found (set HOSTILE_CORPUS)` and pass, and
the corpus rows of `tests/golden.tsv` go unchecked.

The fixtures total about 50 MB, so a clone is large; the crate published to
crates.io contains none of them.

## Rules

- Commit samples gzip-compressed as `name.gz`. Tests read them through
  `crate::test_fixture` (unit tests) or `tests/common::path` (integration
  tests), which inflate them in memory.
- Malware goes in the corpus, gzip-compressed under the same rules, and is
  read through `crate::test_sample` or `tests/common::sample`, which return
  `None` when the corpus is absent.
- Never `include_bytes!` or `include_str!` a sample.
- List every new sample below (or, for malware, in the corpus README) with
  its SHA-256 (of the uncompressed file), where it came from, and why it may
  be redistributed. A note beside a sample (`name.md`) can carry the detail.

## Samples

SHA-256 is of the uncompressed sample. *Not recorded* marks a sample whose
origin still has to be written down.


### elf/

Small ELF executables.

| File | SHA-256 | Origin |
|---|---|---|
| `elf/hello_linux_amd64` | `d21aef9e0e0b02408df4cd04da38466e5eaa584bef0aa9f810bfe2f3fa2c0dad` | *not recorded* |
| `elf/static_kworker_diag` | `0fe51352cc50b6ef706a1699ef5988ead997b06323a21add6c26eef5e84ef16d` | benign control generated for atomdrift's rule tests (traits-dev `testdata/notable/generated/kworker-diag`): a static x86-64 ELF carrying libc's `strerror` table |

### garble/

Go binaries obfuscated with [garble](https://github.com/burrowers/garble), and the program they were built from (`main.go`).

| File | SHA-256 | Origin |
|---|---|---|
| `garble/garble_fresh_linux_amd64` | `d1712b256c7832504ab241c497f3f32cde7b56f5ddc342be2c250178358d2ce9` | built from source in this directory |
| `garble/garble_fresh_split1` | `5151b213511c55847112e81525e8d1a7e022eb239ec704e7c73c46fdc1dedd25` | built from source in this directory |
| `garble/garble_linux_amd64_1` | `bd3c49d1ffa19bda0949c7460378f9fdf0d870cfda0200550cd630daef6d4cee` | built from source in this directory |
| `garble/garble_linux_amd64_10` | `433a4a04b12ae556fe7593dd1095f95a5a8dabb74377e58ea75319e4eb9cb417` | built from source in this directory |
| `garble/garble_linux_amd64_11` | `fa996fc43f8eed60db717409f0fe3d91e5f5aef03a08688f7da101623570bfbb` | built from source in this directory |
| `garble/garble_linux_amd64_12` | `fa6f0b722d0e3568279a4b6168273c0c0e211debb0f4328e17344b25af29e9de` | built from source in this directory |
| `garble/garble_linux_amd64_13` | `f8723f8772b63d599f5985cb523233ed87141c981c13be8ca6fa39d3a3a8f597` | built from source in this directory |
| `garble/garble_linux_amd64_14` | `8a5212e969e9764c70dffb6271553f6b76d813d66bc6d6c65c61ca30cb3a3633` | built from source in this directory |
| `garble/garble_linux_amd64_15` | `69580c68ac42285ab1f990a0d5f8b283a12456ea7bc3dcd77c7d0f7e42172154` | built from source in this directory |
| `garble/garble_linux_amd64_16` | `fe2e903436b41b8eca790dc66ac1c6fbe9d85fa80f5f466d8ff800608e130439` | built from source in this directory |
| `garble/garble_linux_amd64_17` | `fa6366c3b479de68a71870773330bb767b19e862f313e13485f6cb95a59ef8b5` | built from source in this directory |
| `garble/garble_linux_amd64_18` | `6116d484f7e451e75d2b4d640218a87bbf35205492fa7d8c85229e18658395b7` | built from source in this directory |
| `garble/garble_linux_amd64_19` | `f280e9e538c5f7b726ff0c4dced7e0f4d6c74e7705904e85f31bbc728a222746` | built from source in this directory |
| `garble/garble_linux_amd64_2` | `dc42de5914f577c8f2bfd512b491704baf1b8742dec9342f81b176a2f9dde5a6` | built from source in this directory |
| `garble/garble_linux_amd64_20` | `b7ba6d29c38723b4040c96f31e93cbe89367c8f2fed441c766eb66eaac13cabb` | built from source in this directory |
| `garble/garble_linux_amd64_3` | `f9dee9deaccda69effd244a4ac815a3e3dffb52bfee7ddc70e3d4a2c9405e870` | built from source in this directory |
| `garble/garble_linux_amd64_4` | `82cf01b26285446f960697ba5b4fe036a80e0b8784c2e94ae77f17ad6e039b96` | built from source in this directory |
| `garble/garble_linux_amd64_5` | `ccb0714ffce6d39c5f5774146160fdf2f1c91a6a7faa40fc1d02c3e8dcd42211` | built from source in this directory |
| `garble/garble_linux_amd64_6` | `c513568dffe7b039ef8450d5050adca6a514ad5b752b05f35972087138855a44` | built from source in this directory |
| `garble/garble_linux_amd64_7` | `e8079f28d769e1c7f8bd7c5c76fc7cc899df47c3d7ed65d6a310a99dfdb9e0a4` | built from source in this directory |
| `garble/garble_linux_amd64_8` | `34fbc7eebbd4f1ae5286df372105f02eb523ec922f5cbefc4151062e4b759371` | built from source in this directory |
| `garble/garble_linux_amd64_9` | `fdf5f6de692a55cda7344aad0ef0feaf0af2c48ed9adfc9d181f00dfbb4316af` | built from source in this directory |
| `garble/garble_seed_1` | `ae7cc673e0285311a8fa43048f8862c015451dd47f53634c8d43439ee69d2a83` | built from source in this directory |
| `garble/garble_seed_10` | `bcca134b08c7baa62e8b059c2eaca532ea0c1dc933e1af621d256c2ba2b15fc4` | built from source in this directory |
| `garble/garble_seed_2` | `5da0e95bd26bb880bffdafeb024a06f9e2030dd287b452f41bc07e925980e816` | built from source in this directory |
| `garble/garble_seed_3` | `6cd507bfc178a340b647eda7a9af7eb8f84ad83872929dd9991795e5562ff2ed` | built from source in this directory |
| `garble/garble_seed_4` | `2c21584fe4f2a6664168e4cfd24ae36f5ac831c43b80f3f95d0a6e0bdc8c1180` | built from source in this directory |
| `garble/garble_seed_5` | `98b7e11ec008ae9be61f9cd175a4f7c7e054c380be91a7521d36f5b13e32d946` | built from source in this directory |
| `garble/garble_seed_6` | `3d2e13b9965fa0c38f696ba44837ca6f9824e475dfc3b8783f00160dbe295445` | built from source in this directory |
| `garble/garble_seed_7` | `117b9f03ab75b78c2920caf63dfa0d98cf0ce64f1a63bfffa0a3b79c27d9c24a` | built from source in this directory |
| `garble/garble_seed_8` | `a391c7cd328bcc2e576e6a7f7a8add63d9909ee639da04b66eaae32c09af13c5` | built from source in this directory |
| `garble/garble_seed_9` | `a6144d12b67250e22f5aa7ee91a04b6434df50e7db3361c39b2b494387b71ceb` | built from source in this directory |
| `garble/garble_simple_only` | `6578e95d97f8b1046d3d09e978865b73ea91bb0bb893b60b50182459636d3626` | built from source in this directory |
| `garble/garble_simple_test` | `88bf27ba0ad973d888ebae833fea28c1c7ccb8a30e3106fdb581824996f20bf4` | built from source in this directory |

### go_pclntab/

One Go program built stripped for six targets; see [go_pclntab/README.md](go_pclntab/README.md).

| File | SHA-256 | Origin |
|---|---|---|
| `go_pclntab/darwin_amd64` | `54d4a4cd26f7543695787eb381ed65d6cafd8bd64d665f45b498d46d9bc37da7` | [README.md](go_pclntab/README.md) |
| `go_pclntab/darwin_arm64` | `bda259ce427bea82e8259804a834197979d229aa627aabc0092407bdf5babd16` | [README.md](go_pclntab/README.md) |
| `go_pclntab/linux_amd64` | `9c309ec06f83a79ce38f55440fe7c43a64fe048626ff08ea18f9956d00011282` | [README.md](go_pclntab/README.md) |
| `go_pclntab/linux_arm64` | `92061f225fb10be62b0dc746cc422889b70493746e1a874958d58c4b7c4ae59d` | [README.md](go_pclntab/README.md) |
| `go_pclntab/windows_amd64` | `55ccb5c593d8b26dcef124ecc48270a01507932a772d70a6c1fdefd8e8ce8000` | [README.md](go_pclntab/README.md) |
| `go_pclntab/windows_arm64` | `fa4f310e3a21f049b13c2c3ab58bf2ba25a0c8d444f475f03de6fb28955b1a45` | [README.md](go_pclntab/README.md) |

### macho/

Mach-O fixtures: a benign Swift executable and instruction oracles derived from the corpus specimen `rust_heap_xor_installer_universal.macho`.

| File | SHA-256 | Origin |
|---|---|---|
| `macho/rust_arm64_framed_register_writes.bin` | `9ee6da6ea93282f4d33dace64dad2ad847ca7a41954e121b853c98e5c6ff7bb8` | [rust_arm64_framed_register_writes.md](macho/rust_arm64_framed_register_writes.md) |
| `macho/rust_arm64_register_writes.bin` | `6ab047751369f7ff63c16dfcb684ced5c28f77da63f5d02e9264e9cbc2e4f1bd` | [rust_arm64_register_writes.md](macho/rust_arm64_register_writes.md) |
| `macho/swift_small_strings_webview.macho` | `e804a52fe033d7e99f4e51c5b7f70bd5101e61de1478f5c619219fea8ef8a957` | [swift_small_strings_webview.md](macho/swift_small_strings_webview.md) |

### pe/

Windows PE executables and DLLs, benign and .NET.

| File | SHA-256 | Origin |
|---|---|---|
| `pe/does-nothing-windows-amd64.exe` | `690dffe97a943cec1569228e658dc6a1ed05d6a1b0884f35e5c29a8c0c1b58a2` | *not recorded* |
| `pe/dotnet_unsigned_x86.dll` | `12e477ab6a025ca701babb7ff902d485ad83f6b59aeff1fb838ece5eecd04202` | *not recorded* |
| `pe/gobump_windows_amd64.exe` | `ba49bd5dcee14aa5d197901fc8f0c99515f8f069ae14e8f479b38540d18bc509` | *not recorded* |
| `pe/hello_windows.exe` | `018628e34108c5d6dfe9e8a633120a90313f8fffd7a15feacc361cd5fc2088e0` | *not recorded* |
| `pe/msvc_console_amd64.exe` | `bc457d403feeab416d25aebaecf35b7d91aa9675a587eefe6ed237de290d5718` | *not recorded* |
| `pe/rtc.dll` | `4332c52e01571bbb1a1903661b31822e0ccca164cc1789b1ecb86eeaf245231c` | *not recorded* |

### rust_elf/

A Rust program built stripped; see [rust_elf/README.md](rust_elf/README.md).

| File | SHA-256 | Origin |
|---|---|---|
| `rust_elf/linux_amd64` | `e3659a9d5f69bb37cbe65eb13738a767b893c6886e3fb31cc5d3a4d8320940bf` | [README.md](rust_elf/README.md) |

### script/

Obfuscated scripts with no live payload.

| File | SHA-256 | Origin |
|---|---|---|
| `script/jso-inert-permutation.js` | `354340394f92cca946229ba4bac7e2d057a24994e7e4c1bf65164abbbda9132c` | *not recorded* |
| `script/vbscript-encode.asp` | `8f23f05d5f97707f4e3e4d90175a099fb924b07c9ed7b81e3a1b8d4bc1c471df` | *not recorded* |
