fn main() {
    let folder = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rerun-if-changed=uac-guard.res");
    println!("cargo:rustc-link-arg-bins={folder}\\uac-guard.res");
}
