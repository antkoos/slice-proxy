use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn copy_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir(&from, &to)?;
        } else if file_type.is_file() {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

fn android_triple(arch: &str) -> Option<&'static str> {
    match arch {
        "aarch64" => Some("aarch64-linux-android"),
        "arm" => Some("armv7a-linux-androideabi"),
        "x86_64" => Some("x86_64-linux-android"),
        "x86" => Some("i686-linux-android"),
        _ => None,
    }
}

/// Cross-compile the bundled hev-socks5-tunnel C sources (lwIP + hev-task-system
/// + libyaml + tunnel) with the Android NDK clang toolchain.
fn build_hev_socks5_tunnel() {
    println!("cargo:rerun-if-changed=third_party/hev-socks5-tunnel/impl");
    println!("cargo:rerun-if-env-changed=ANDROID_NDK_HOME");
    println!("cargo:rerun-if-env-changed=NDK_HOME");
    println!("cargo:rerun-if-env-changed=ANDROID_NDK_ROOT");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("android") {
        return;
    }

    let ndk = env::var("ANDROID_NDK_HOME")
        .or_else(|_| env::var("NDK_HOME"))
        .or_else(|_| env::var("ANDROID_NDK_ROOT"))
        .expect(
            "build hev-socks5-tunnel for Android: set ANDROID_NDK_HOME, NDK_HOME or ANDROID_NDK_ROOT",
        );
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let triple = android_triple(&arch)
        .unwrap_or_else(|| panic!("unsupported Android target arch {arch:?} for hev-socks5-tunnel"));
    let host = env::var("HOST").unwrap_or_default();
    let host_tag = if host.contains("darwin") {
        "darwin-x86_64"
    } else {
        "linux-x86_64"
    };
    let bin = Path::new(&ndk)
        .join("toolchains/llvm/prebuilt")
        .join(host_tag)
        .join("bin");
    let api = env::var("HEV_ANDROID_API").unwrap_or_else(|_| "24".to_string());
    let clang = bin.join(format!("{triple}{api}-clang"));
    if !clang.exists() {
        panic!("Android NDK clang wrapper not found at {}", clang.display());
    }
    let ar = bin.join("llvm-ar");
    let strip = bin.join("llvm-strip");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let work = out_dir.join("hev-impl");
    if work.exists() {
        fs::remove_dir_all(&work).unwrap();
    }
    let src = Path::new("third_party/hev-socks5-tunnel/impl");
    copy_dir(src, &work).expect("copy hev-socks5-tunnel sources");

    let jobs = env::var("NUM_JOBS").unwrap_or_else(|_| "4".to_string());
    let status = Command::new("make")
        .arg(format!("-j{jobs}"))
        .arg("static")
        .arg(format!("CC={}", clang.display()))
        .arg(format!("PP={}", clang.display()))
        .arg(format!("AR={}", ar.display()))
        .arg(format!("STRIP={}", strip.display()))
        .env("CFLAGS", "-DFD_SET_DEFINED -DSOCKLEN_T_DEFINED")
        .current_dir(&work)
        .status()
        .expect("failed to run make for hev-socks5-tunnel");
    assert!(
        status.success(),
        "failed to build hev-socks5-tunnel for Android"
    );

    let libs = [
        ("bin", "hev-socks5-tunnel"),
        ("third-part/hev-task-system/bin", "hev-task-system"),
        ("third-part/lwip/bin", "lwip"),
        ("third-part/yaml/bin", "yaml"),
    ];
    for (dir, lib) in libs {
        let path = work.join(dir);
        let archive = path.join(format!("lib{lib}.a"));
        assert!(
            archive.exists(),
            "missing built archive {}",
            archive.display()
        );
        println!("cargo:rustc-link-search=native={}", path.display());
        println!("cargo:rustc-link-lib=static={lib}");
    }
}

fn main() {
    tauri_build::build();
    build_hev_socks5_tunnel();
}
