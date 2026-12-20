# ARM64 UTF-16 string fixture

SHA-256: `556a77219ef2c9c4c5039ff384eeb89d8373e55ac5c873e064f2d887c2dc999f`

Benign: compiled from the source below, never run by the tests. It holds one
aligned UTF-16 literal, one at an odd offset, and one whose closing zeros are
a .NET Native AOT zero-fill command (the `__managedcode` section marks the
file as Native AOT).

```sh
clang -arch arm64 -mmacosx-version-min=12.0 -O0 -o wide wide.c && strip wide
```

```c
typedef __CHAR16_TYPE__ char16_t;
/* Aligned UTF-16, as a compiler emits it. */
const char16_t aligned[] = u"https://wide.example.com/aligned";
/* Packed bytes at an odd offset. */
__attribute__((aligned(16))) const unsigned char packed[] =
    "\x01" "/\0o\0p\0t\0/\0w\0i\0d\0e\0\0";
/* .NET Native AOT: a 5-byte zero fill (0x29) ends the string. */
__attribute__((aligned(16))) const unsigned char dehydrated[] =
    "\x42" "/\0b\0i\0n\0/\0n\0a\0t\0i\0v\0e\x29\x05";
__attribute__((section("__TEXT,__managedcode"))) int main(void) {
  return aligned[0] + packed[0] + dehydrated[0];
}
```
