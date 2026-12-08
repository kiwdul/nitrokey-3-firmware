use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let csrc_dir = manifest_dir.join("csrc");
    let vendor_mldsa = manifest_dir.join("vendor/mldsa");

    println!("cargo:rerun-if-changed=csrc/nk3_mldsa87_config.h");
    println!("cargo:rerun-if-changed=vendor/mldsa/mldsa_native.c");
    println!("cargo:rerun-if-changed=vendor/mldsa/mldsa_native.h");

    let mut build = cc::Build::new();
    build
        .file(vendor_mldsa.join("mldsa_native.c"))
        .include(&csrc_dir)
        .include(&vendor_mldsa)
        .define("MLD_CONFIG_FILE", "\"nk3_mldsa87_config.h\"")
        .flag_if_supported("-std=c99")
        .flag_if_supported("-ffunction-sections")
        .flag_if_supported("-fdata-sections")
        .flag_if_supported("-fno-unwind-tables")
        .flag_if_supported("-fno-asynchronous-unwind-tables")
        .warnings(false);

    if std::env::var_os("CARGO_FEATURE_VERIFY").is_some() {
        build.define("NK3_MLDSA87_ENABLE_VERIFY", "1");
    }

    build.compile("mldsa87_native");
}
