# go_garble fixtures

Benign synthetic Go programs built with `garble -literals -seed=o9WDTZ4CN4w`
and `-ldflags="-s -w"` to exercise `stng`'s garble literal recovery across
architectures, formats, and garble generations (used by
`tests/it/garble_literals.rs`):

| Fixture | Go / garble | What it covers |
|---|---|---|
| `v14_linux_arm64.gz` | Go 1.23.6 / `garble v0.14.0` | `EM_AARCH64` ELF direct decoders + stripped-section-header `PT_LOAD` fallback |
| `v14_windows_arm64.exe.gz` | Go 1.23.6 / `garble v0.14.0` | `COFF_MACHINE_ARM64` PE direct decoders (`quantum = 4`) |
| `v18_linux_amd64.gz` | Go 1.27.4 / `garble v0.18.0` | `amd64` proxy structs + per-literal `garbleStringCaster` + `runtime.mallocgc` |
| `v18_linux_arm64.gz` | Go 1.27.4 / `garble v0.18.0` | `arm64` proxy structs + Go 1.26+ `textStart == 0` pclntab + stripped-shdr fallback |
| `v18_windows_amd64.exe.gz` | Go 1.27.4 / `garble v0.18.0` | `windows/amd64` PE proxy decoders |
| `head_linux_amd64.gz` | Go 1.27.4 / `garble` `a1e5d5c3` | `amd64` function-owned proxy structs, shared decoders, shared `stringConversionAdapter(x, low, high)` |
| `head_linux_arm64.gz` | Go 1.27.4 / `garble` `a1e5d5c3` | `arm64` function-owned proxy structs, shared decoders, shared `stringConversionAdapter(x, low, high)` |
