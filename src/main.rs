// Sous Windows : pas de console derrière la fenêtre.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod audio;
mod crypto;
mod guard;
mod mailbox;
mod media;
mod p2p;
mod pq;
mod net;
mod store;
mod tor;
mod video;

use eframe::egui;
use std::path::PathBuf;

/// Mode autonome : une boîte aux lettres sans fenêtre, pour un ordinateur
/// toujours allumé. Elle garde du courrier scellé qu'elle ne peut pas lire.
fn run_mailbox(port: u16) -> ! {
    use std::sync::{Arc, Mutex};
    // Programme sans console sous Windows : il en faut une ici pour afficher le code.
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn AllocConsole() -> i32;
        }
        unsafe { AllocConsole() };
    }
    let path = dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Voile")
        .join("boite-aux-lettres.json");
    let mb: mailbox::Mailbox = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mb = Arc::new(Mutex::new(mb));
    // Identité gardée d'un lancement à l'autre : le code de la boîte ne change pas.
    let id_path = path.with_file_name("boite-aux-lettres.cle");
    let ident = std::fs::read_to_string(&id_path)
        .ok()
        .and_then(|h| crypto::identity_from_hex(h.trim()))
        .unwrap_or_else(|| {
            let k = crypto::new_identity();
            if let Some(dir) = id_path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(&id_path, crypto::hex(&k.to_bytes()));
            k
        });
    let code = crypto::public_hex(&ident);
    let (net, rx) =
        net::Net::open(ident, egui::Context::default(), Some(mb.clone()), net::Routes {
            listen: Some(port),
            proxy: String::new(),
            iroh: Some(false),
            tor: Some(tor::TorDir::Keep(path.with_file_name("boite-tor"))),
            tor_only: false,
        });
    match &net.error {
        None => println!("Code de cette boîte aux lettres (à coller dans Réglages de Voile) :\n{code}"),
        Some(e) => eprintln!("Connexion automatique indisponible : {e}"),
    }
    match net.port() {
        Some(p) => println!("Boîte aux lettres Voile à l'écoute sur le port {p}. Ctrl+C pour arrêter."),
        None => {
            eprintln!("Impossible d'ouvrir le port {port}.");
            std::process::exit(1);
        }
    }
    let mut last = String::new();
    loop {
        // Les pairs voient une boîte aux lettres : on répond à leur bonjour.
        while let Ok(ev) = rx.try_recv() {
            match ev {
                net::NetEvent::Connected { key, .. } => {
                    net.send(&key, net::Wire::Hello { name: "Boîte aux lettres".into(), tags: vec![], mailbox: true, kem: String::new(), avatar: String::new(), bio: String::new(), status: "online".into(), banner: 0 });
                }
                net::NetEvent::Info(m) => eprintln!("{m}"),
                _ => {}
            }
        }
        let snap = serde_json::to_vec(&*mb.lock().unwrap()).unwrap_or_default();
        let (t, r) = net.mailbox_stats();
        let line = format!("{t} enveloppe(s) gardée(s) pour {r} destinataire(s)");
        if line != last {
            println!("{line}");
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(&path, &snap);
            last = line;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--boite-aux-lettres") {
        let port = args.get(i + 1).and_then(|p| p.parse().ok()).unwrap_or(47900);
        run_mailbox(port);
    }
    let shot: Option<PathBuf> = args
        .iter()
        .position(|a| a == "--screenshot")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from);

    let mut vp = egui::ViewportBuilder::default()
        .with_title("Voile")
        .with_inner_size([1280.0, 760.0])
        .with_min_inner_size([900.0, 560.0]);
    #[cfg(not(target_os = "macos"))]
    {
        vp = vp.with_app_id("voile");
        if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../docs/icone.png")) {
            vp = vp.with_icon(icon);
        }
    }
    let mut options = eframe::NativeOptions::default();
    #[cfg(windows)]
    {
        options.renderer = eframe::Renderer::Wgpu;
    }
    if shot.is_some() {
        vp = vp.with_active(false);
        #[cfg(target_os = "macos")]
        {
            options.event_loop_builder = Some(Box::new(|b| {
                use winit::platform::macos::EventLoopBuilderExtMacOS;
                b.with_activate_ignoring_other_apps(false);
            }));
        }
    }
    options.viewport = vp;
    eframe::run_native(
        "Voile",
        options,
        Box::new(move |cc| Ok(Box::new(app::VoileApp::new(cc, shot)))),
    )
}
