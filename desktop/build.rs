fn main() {
    println!("cargo:rerun-if-changed=icons/icon.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winresource::WindowsResource::new()
            .set_icon("icons/icon.ico")
            .set("ProductName", "R2W Desktop")
            .set("FileDescription", "R2W Desktop")
            .compile()
            .expect("Не удалось встроить значок и версию Windows");
    }
    slint_build::compile_with_config(
        "slint/panel.slint",
        slint_build::CompilerConfiguration::new()
            .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles),
    )
    .expect("Не удалось собрать интерфейс");
}
