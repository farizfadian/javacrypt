# Changelog

All notable changes to JavaCrypt are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-08

First release. JavaCrypt is the Java member of the GoCrypt family: it implements the family's three
`ENC(...)` formats byte for byte with GoCrypt, the reference implementation.

### Added

- `Encryptor`: AES-256-GCM with PBKDF2-HMAC-SHA256, the family's default mode. Java Jasypt has no
  such mode, so until now a Java service could not read these values.
- `JasyptEncryptor`: `PBEWithMD5AndDES`, the family's `--jasypt` mode, readable by Java Jasypt itself.
- `JasyptStrongEncryptor`: the family's AES-256-CBC layout. It is not the format of Jasypt's
  `PBEWithHmacSHA256AndAES_256`; Jasypt cannot read it.
- `StringEncryptor` interface with the family's helpers: `encryptWithPrefix`, `decryptPrefixed`,
  `decryptAllInString`, `decryptAllInStringLossy`, `decryptMap`, plus `JavaCrypt.isEncrypted`.
- `ConfigLoader` for `.env` files, flat YAML and Java `.properties` files, with any
  `StringEncryptor`. `setToSystemProperties` takes the place of the family's `setToEnv`.
- Command-line interface in the library jar: `java -jar javacrypt-1.0.0.jar encrypt | decrypt |
  encrypt-file | decrypt-file`, with the options of `gocrypt-cli` and `rustcrypt`.
- `JavaCryptException`, one unchecked exception with an `ErrorCode`.
- Example: a SmallRye Config interceptor for Quarkus applications (`examples/smallrye-config`).

### Compatibility

- Java 8 or later. No dependencies.
- Tested on Java 8, 11, 17, 21 and 25, on Linux, Windows and macOS.
- Byte-identical to GoCrypt v1.0.0 for fixed salts in all three modes, including a non-ASCII
  password; live round trips with the released `gocrypt-cli` v1.0.0 and `rustcrypt` v1.0.0, on
  Linux, Windows and macOS.
- `JasyptEncryptor` interoperates with Jasypt 1.9.3 in both directions. With a non-ASCII password
  only on Java 25: on Java 8 to 21 Jasypt itself rejects such a password.
- PyCrypt 1.0.1 and NodeCrypt 1.0.1 were checked once by hand (three modes, both directions, ASCII
  values). PHPCrypt has not been run.

[Unreleased]: https://github.com/farizfadian/javacrypt/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/farizfadian/javacrypt/releases/tag/v1.0.0
