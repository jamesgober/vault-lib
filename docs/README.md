# vault-lib documentation

| Document | What it covers |
|---|---|
| [API.md](./API.md) | Every public item with examples: the single secret, sealed and encrypted secrets, the vault, and the traits around them |
| [PLATFORM-NOTES.md](./PLATFORM-NOTES.md) | What each protection means on Linux, Android, Apple systems, Windows and everywhere else, including what sealing does to a lock |
| [SECURITY.md](./SECURITY.md) | What the crate protects against, what no library can, what the vault does and does not add, how the unsafe code is checked, and how to report a problem |
| [PERFORMANCE.md](./PERFORMANCE.md) | Measured cost of reading, making and dropping a secret, of sealed and encrypted reads, of vault reads alone and from eight threads, and the method |
| [release/](./release/) | The notes for each release |

The README has the [limits](../README.md#limits) and the
[differences from secrecy](../README.md#coming-from-secrecy). Changes are in
[CHANGELOG.md](../CHANGELOG.md).
