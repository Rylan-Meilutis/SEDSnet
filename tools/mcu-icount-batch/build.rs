fn main() {
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::copy("memory.x", out.join("memory.x")).unwrap();
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rerun-if-changed=memory.x");
    // Canonical frames written by the host report (count.sh sets this).
    let frames = std::env::var("BATCH_FRAMES").expect("BATCH_FRAMES: frames file from the report");
    std::fs::copy(&frames, out.join("frames.bin")).unwrap();
    println!("cargo:rerun-if-env-changed=BATCH_FRAMES");
    println!("cargo:rerun-if-changed={frames}");
}
