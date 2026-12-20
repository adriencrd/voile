/// Ajoute l'icône et le nom au programme Windows.
fn main() {
    println!("cargo:rerun-if-changed=packaging/voile.ico");
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("packaging/voile.ico").set("ProductName", "Voile").set("FileDescription", "Voile");
        res.compile().expect("ressources Windows");
    }
}
