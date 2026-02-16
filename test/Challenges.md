# SecretDecoderRing-MCP Decryption Challenges

Test challenges for validating the MCP tools. Each challenge contains a real encrypted ciphertext — generated with actual cryptographic libraries — along with the key and IV/nonce where applicable. The encryption algorithm is unknown. Use `sdr_decrypt_all` to identify it.

All ciphertexts are base64-encoded. Keys and IVs are provided in their noted format (base64, hex, or ASCII).

---

## Challenge 1

- **Ciphertext:** `mkMZuDOg2HNKE1Pl/hxe6J0UuYeLOYGu/c+HFyTkUoE=`
- **Key:** `U3VwZXJTZWNyZXRLZXkxNg==` (base64)
- **IV:** `AAAAAAAAAAAAAAAAAAAAAA==` (base64)

<details><summary>Answer</summary>TopSecretPassword!</details>

---

## Challenge 2

- **Ciphertext:** `FmvaQzDIvXB5ETkOZII8abNvoxQNvKD6UrRZX5mlsYw=`
- **Key:** `QW5vdGhlcktleTEyOGJpdA==` (base64)
- **IV:** Not needed

<details><summary>Answer</summary>OpenSesame2024!!</details>

---

## Challenge 3

- **Ciphertext:** `fG1gzZiwv262woefF56DWA==`
- **Key:** `REVTa2V5ODg=` (base64)
- **IV:** `0x0000000000000000` (hex)

<details><summary>Answer</summary>admin123</details>

---

## Challenge 4

- **Ciphertext:** `6NvXcH1vKtVWHXE4Q2e24g==`
- **Key:** `BlowfishKey12345` (ASCII)
- **IV:** `0x0000000000000000` (hex)

<details><summary>Answer</summary>P@ssw0rd</details>

---

## Challenge 5

- **Ciphertext:** `BeIs3kkC76idn9ARoSQ7qQ==`
- **Key:** `SmR5T25kWFhKZHlUdm5YWEpkeVRoc2Rk` (base64)
- **IV:** `0x0000000000000000` (hex)

<details><summary>Answer</summary>Welcome1</details>

---

## Challenge 6

- **Ciphertext:** `uT7CHn1z9NJyKiCTgO2lfg==`
- **Key:** `rc4secretkey` (ASCII)
- **IV:** Not needed

<details><summary>Answer</summary>EncryptedWithRC4</details>

---

## Challenge 7

- **Ciphertext:** `rUrEAbKjKQLkY3ptzangwg==`
- **Key:** `Q2hhQ2hhMjBLZXlNdXN0QmUzMkJ5dGVzTG9uZyEhISE=` (base64)
- **IV/Nonce:** `0x000000000000000000000000` (hex, 12 bytes)

<details><summary>Answer</summary>StreamCipherFTW!</details>

---

## Challenge 8

Ciphertext includes a 16-byte authentication tag appended at the end.

- **Ciphertext:** `Nyqa4iMYoncyREylyTnGmEmlEPVOxrbnJ0QzOab7l3M=`
- **Key:** `R0NNLUFFUy0yNTZLZXkhITEyMzQ1Njc4OTAxMjM0NTY=` (base64, 32 bytes)
- **IV/Nonce:** `0x010101010101010101010101` (hex, 12 bytes)

<details><summary>Answer</summary>AuthenticatedMsg</details>

---

## Challenge 9

- **Ciphertext:** `1sjlUDQ6DcSuGU3s82kSNA==`
- **Key:** `CastKeyIs16Byte!` (ASCII)
- **IV:** Not needed

<details><summary>Answer</summary>CastTest</details>

---

## Challenge 10

- **Ciphertext:** `0RIUBE+NQEDQ8o2u7M/NYg==`
- **Key:** `RC2Key16ByteLng!` (ASCII)
- **IV:** `0x0000000000000000` (hex)

<details><summary>Answer</summary>RC2Works!</details>

---

## Challenge 11

- **Ciphertext:** `fHChmq/2x7U5lT/DZlrF`
- **Key:** `U2Fsc2EyMEtleU11c3RCZTMyQnl0ZXNMb25nISEhISE=` (base64)
- **IV/Nonce:** `0x0000000000000000` (hex, 8 bytes)

<details><summary>Answer</summary>DancingCipher!!</details>

---

## Challenge 12

Ciphertext includes a 16-byte authentication tag appended at the end.

- **Ciphertext:** `E+PV2RKTcAw4Z5OFPr6O+iRL9l+nnUk4f7x1X5bq`
- **Key:** `UG9seTEzMDVOZWVkc0EzMkJ5dGVLZXlIZXJlIQAAAAA=` (base64, 32 bytes)
- **IV/Nonce:** `0x020202020202020202020202` (hex, 12 bytes)

<details><summary>Answer</summary>VerifiedSecret</details>

---

## Challenge 13

- **Ciphertext:** `FAYaQqNdCS7AmsLyKbDGrZSQmcYoOTnaGX9uUauxd5I=`
- **Key:** `VGhpczMyQnl0ZUtleUZvckFFUzI1NkVuY3J5cHQhWFk=` (base64, 32 bytes)
- **IV:** `VW5pcXVlSVYxNkJ5dGVzIQ==` (base64, 16 bytes)

<details><summary>Answer</summary>Highly.Classified.Data</details>

---

## Challenge 14

- **Ciphertext:** `CyoxLQwHByokDhcAJA0GAABV` (base64)
- **Key:** `SecretXORkey` (ASCII)
- **IV:** Not needed

<details><summary>Answer</summary>XOR_is_everywhere!</details>

---

## Challenge 15

- **Ciphertext:** `LyMuNSMwJx0BcB0gJyMhLSwdNzAu` (base64)
- **Key:** Unknown — brute-forceable
- **IV:** Not needed

<details><summary>Answer</summary>malware_C2_beacon_url</details>

---

## Challenge 16

- **Ciphertext:** `gAAAAABlU_EAAAAAAAAAAAAAAAAAAAAAAH8B0f3jGocOZQnaeQ3aiWAGUbVsc43MK8A6stHoxjEdZt3wdkVvEF4LPVArys_LCy9-gUfOiGlJD2fchHNNxbM=`
- **Key:** `RmVybmV0U2lnbktleSEhIUZlcm5ldEVuY0tleSEhISE=` (base64, 32 bytes)
- **IV:** Not needed (embedded in token)

<details><summary>Answer</summary>Fernet_token_cracked!</details>

---

## Challenge 17

- **Ciphertext:** `6NTsI+kVwe7IX/GXVPGhvUYc+2YdDCkE0NzscDaWDAdtfnstYg==`
- **Key:** `QUVTLVNJVi1LZXlNdXN0QmUzMkJ5dGVzISEhISEhISE=` (base64, 32 bytes)
- **IV:** Not needed

<details><summary>Answer</summary>SIV_nonce_misuse_safe</details>

---

## Challenge 18

- **Ciphertext:** `3n2Rx/ckJUCn5cyT8VVeBdPNB9uAOmkqhyjIIClfx1M=`
- **Key:** `TwofishKey128bit` (ASCII)
- **IV:** `0x00000000000000000000000000000000` (hex, 16 bytes)

<details><summary>Answer</summary>KeePassCracked!!</details>

---

## Batch Challenge

All 18 ciphertexts for `sdr_batch_decrypt` testing:

```
mkMZuDOg2HNKE1Pl/hxe6J0UuYeLOYGu/c+HFyTkUoE=
FmvaQzDIvXB5ETkOZII8abNvoxQNvKD6UrRZX5mlsYw=
fG1gzZiwv262woefF56DWA==
6NvXcH1vKtVWHXE4Q2e24g==
BeIs3kkC76idn9ARoSQ7qQ==
uT7CHn1z9NJyKiCTgO2lfg==
rUrEAbKjKQLkY3ptzangwg==
Nyqa4iMYoncyREylyTnGmEmlEPVOxrbnJ0QzOab7l3M=
1sjlUDQ6DcSuGU3s82kSNA==
0RIUBE+NQEDQ8o2u7M/NYg==
fHChmq/2x7U5lT/DZlrF
E+PV2RKTcAw4Z5OFPr6O+iRL9l+nnUk4f7x1X5bq
FAYaQqNdCS7AmsLyKbDGrZSQmcYoOTnaGX9uUauxd5I=
CyoxLQwHByokDhcAJA0GAABV
LyMuNSMwJx0BcB0gJyMhLSwdNzAu
gAAAAABlU_EAAAAAAAAAAAAAAAAAAAAAAH8B0f3jGocOZQnaeQ3aiWAGUbVsc43MK8A6stHoxjEdZt3wdkVvEF4LPVArys_LCy9-gUfOiGlJD2fchHNNxbM=
6NTsI+kVwe7IX/GXVPGhvUYc+2YdDCkE0NzscDaWDAdtfnstYg==
3n2Rx/ckJUCn5cyT8VVeBdPNB9uAOmkqhyjIIClfx1M=
```
