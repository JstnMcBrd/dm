# dm

## About

Command-line application for encrypted chat over TCP.

I wrote this project to teach myself Rust.

## Disclaimer

This project uses simple end-to-end encryption, but it is far from comprehensive and could have many potential vulnerabilities.

I designed it as a fun experiment, not a reliable secure communication method. Do not use this project for anything important.

## Limitations

* No peer authentication (unlike TLS)
  * Vulnerable to man-in-the-middle attacks
* No protection against hostile or incompatible peers
  * Malformed input from the sender can crash the receiver
* Observers can see the length and timing of messages
* No rekeying - the same keys are used the entire session
* [`ml-kem`](https://crates.io/crates/ml-kem) has not been independently audited

## Versioning

This project abides by [Semantic Versioning](https://semver.org/) and [Keep A Changelog](https://keepachangelog.com/).

## Development

You must have Cargo installed. See the [documentation](https://doc.rust-lang.org/cargo/).

Format and lint the project:

```sh
cargo fmt
cargo clippy
```

Test the project:

```sh
cargo test
```

Run the project:

```sh
cargo run
```

Build the project:

```sh
cargo build --release
```
