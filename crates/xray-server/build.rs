fn main() {
    println!("cargo:rerun-if-changed=src/compat.c");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        let mut build = cc::Build::new();
        build.file("src/compat.c").flag("-fno-stack-protector");
        if let Some(inc) = std::env::var_os("DEP_MIMALLOC_INCLUDE_DIR") {
            build.include(inc);
        }
        build.compile("xray_compat");
        println!("cargo:rustc-link-arg=-Wl,--undefined=__isoc23_sscanf");
        println!("cargo:rustc-link-arg=-Wl,--undefined=__isoc23_strtol");
        println!("cargo:rustc-link-arg=-Wl,--undefined=xray_mimalloc_init");
    }
}
