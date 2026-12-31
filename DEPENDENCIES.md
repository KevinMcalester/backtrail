# What backtrail needs

It uses no outside Rust crates, only Rust's own standard library. `Cargo.lock` lists one package: backtrail itself.

## To run it

- The program, one file. It needs no other program, no service and no internet connection.
- On Windows, a build made the usual way also needs `VCRUNTIME140.dll`, from Microsoft's Visual C++ runtime. Many computers already have it.
- [Hayabusa](https://github.com/Yamato-Security/hayabusa), only if you want to turn Windows event logs into a timeline first. It is a separate program, and backtrail never starts it.

## To install it with `install.sh` (Linux and macOS)

- `bash` and the usual system tools: `uname`, `grep`, `install`, `mktemp` and the like.
- For a ready-made build: `curl`, `tar`, and `sha256sum` or `shasum`. The script gets the build and its checksums from this project's releases page.
- In a copy of the code, with `cargo` installed: what is listed under "To build it". Nothing is fetched from the releases page then.

## To build it

- Rust 1.85 or newer, with `cargo`. The code uses the 2024 edition, which starts at 1.85.
- The linker Rust needs on your system: a C compiler such as `gcc` or `clang` on Linux, the Xcode command line tools on macOS, the Visual Studio C++ build tools on Windows.
- No crates are downloaded, so `cargo build --release --locked --offline` works.

## To test it

- `cargo test` needs only what the build needs.
- The scripts in `tests/*.py` measure how often the answers are right. They need Python 3.8 or newer and no extra packages. You give them the path to the built program.
- The three `tests/real_*.py` scripts also need your own Suricata `eve.json`. It stays on your computer.

## What GitHub runs

Two workflows in `.github/workflows` use these Actions, all made by GitHub:

| Action | Version | Used in |
|---|---|---|
| `actions/checkout` | `v4` | `tests.yml`, `release.yml` |
| `actions/upload-artifact` | `v4` | `release.yml` |
| `actions/download-artifact` | `v4` | `release.yml` |

`v4` is a tag that can move to a newer 4.x version. It is not a fixed commit.

Both workflows install the current stable Rust with `rustup`. They also use tools that come with GitHub's machines: `man` and `col` for the tests, and `7z`, `tar`, `sha256sum` and `gh` for a release. The Python scripts are not run there.
