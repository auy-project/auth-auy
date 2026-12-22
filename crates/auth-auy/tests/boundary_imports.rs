//! Prova estática da fronteira do núcleo: sem dependências de protocolo, HTTP ou crypto.
#![allow(
    missing_docs,
    clippy::missing_panics_doc,
    reason = "teste de fronteira usa asserts e leitura de manifesto"
)]

const MANIFEST: &str = include_str!("../Cargo.toml");

#[test]
fn boundary_imports_core_is_pure() {
    assert!(
        MANIFEST.contains("#![no_std]") || include_str!("../src/lib.rs").contains("#![no_std]")
    );
    let dependencies = section("dependencies");
    assert_eq!(
        dependencies.trim(),
        "commons-auy = { workspace = true, optional = true }",
        "núcleo só aceita commons-auy opcional para telemetria: {dependencies}"
    );
    let features = section("features");
    assert!(
        features.contains("default = []") && features.contains("telemetry = [\"dep:commons-auy\"]"),
        "telemetria precisa ser feature opt-in sem alterar o default no_std: {features}"
    );
    let dev_dependencies = section("dev-dependencies");
    assert_eq!(dev_dependencies.trim(), "trybuild = { workspace = true }");
    assert!(include_str!("../src/lib.rs").contains("extern crate alloc;"));
}

fn section(name: &str) -> String {
    let marker = format!("[{name}]");
    let mut lines = MANIFEST.lines();
    let mut found = false;
    let mut body = String::new();
    for line in lines.by_ref() {
        if line.trim() == marker {
            found = true;
            break;
        }
    }
    assert!(found, "seção {marker} ausente");
    for line in lines {
        if line.trim_start().starts_with('[') {
            break;
        }
        body.push_str(line);
        body.push('\n');
    }
    body
}
