//! The program the tests judge.

/// The path of the `upstreamer` program under test: `UPSTREAMER_BIN` where it is set, which may
/// name any implementation of the program, and the binary Cargo built with the tests otherwise.
pub fn upstreamer_bin() -> std::path::PathBuf {
    std::env::var_os("UPSTREAMER_BIN")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_upstreamer").into())
        .into()
}
