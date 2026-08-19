fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    // If it's empty or unset we're likely running unittest or clippy check. Don't link any library.
    if std::env::var_os("CXX_OUTDIR").is_none_or(|x| x.is_empty()) {
        return;
    }

    // A few dynamic links
    println!("cargo:rustc-link-lib=dylib=flatbuffers");
    println!("cargo:rustc-link-lib=dylib=protobuf");
    println!("cargo:rustc-link-lib=dylib=resolv");
    println!("cargo:rustc-link-lib=dylib=lc3");
    println!("cargo:rustc-link-lib=dylib=fmt");
    println!("cargo:rustc-link-lib=dylib=crypto");
}
