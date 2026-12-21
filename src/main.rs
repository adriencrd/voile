// Sous Windows : pas de console derrière la fenêtre.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod audio;
mod crypto;
mod guard;
mod ids;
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

/// Adresses réservées par une boîte autonome.
const MAX_BOX_ADDRS: usize = 64;

/// Écrit un fichier que seul l'utilisateur peut lire.
fn write_private(path: &std::path::Path, data: &[u8]) {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    if let Err(e) = o.open(path).and_then(|mut f| f.write_all(data)) {
        eprintln!("Écriture impossible : {e}");
    }
}

/// Mode autonome : une boîte aux lettres sans fenêtre, pour un ordinateur
/// toujours allumé. Elle garde du courrier scellé qu'elle ne peut pas lire.
fn run_mailbox() -> ! {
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
            write_private(&id_path, crypto::hex(&k.to_bytes()).as_bytes());
            k
        });
    let main = ids::LocalId::new(ident);
    let code = main.me.clone();
    // Adresses réservées, une par relation : deux contacts de la même personne ne voient pas la même boîte.
    let addr_path = path.with_file_name("boite-adresses.cle");
    let mut addrs: Vec<Arc<ids::LocalId>> = std::fs::read_to_string(&addr_path)
        .unwrap_or_default()
        .lines()
        .filter_map(ids::LocalId::from_hex)
        .collect();
    let specs = |addrs: &[Arc<ids::LocalId>]| {
        let mut v = vec![ids::IdSpec { id: main.clone(), allow: ids::Allow::Open, publish: true, fetch: None }];
        v.extend(addrs.iter().map(|a| ids::IdSpec { id: a.clone(), allow: ids::Allow::Mail, publish: true, fetch: None }));
        v
    };
    let (net, rx) =
        net::Net::open(main.clone(), egui::Context::default(), Some(mb.clone()), net::Routes {
            listen: None,
            proxy: String::new(),
            iroh: None,
            tor: Some(tor::TorDir::Keep(path.with_file_name("boite-tor"))),
            tor_only: true,
        }, specs(&addrs));
    match &net.error {
        None => println!("Code de cette boîte aux lettres (à coller dans Réglages de Voile, à garder pour vous) :\n{code}\nElle est joignable par Tor, sans ouvrir de port. Ctrl+C pour arrêter."),
        Some(e) => eprintln!("Connexion à Tor impossible : {e}"),
    }
    let mut last = String::new();
    loop {
        // Les pairs voient une boîte aux lettres : on répond à leur bonjour.
        while let Ok(ev) = rx.try_recv() {
            match ev {
                net::NetEvent::Connected { key, .. } => {
                    net.send(&key, net::Wire::Hello { name: "Boîte aux lettres".into(), tags: vec![], mailbox: true, kem: String::new(), avatar: String::new(), bio: String::new(), status: "online".into(), banner: 0, boxes: vec![] });
                }
                net::NetEvent::Wire { key, wire: net::Wire::BoxNew } if addrs.len() < MAX_BOX_ADDRS => {
                    let id = ids::LocalId::random();
                    let me = id.me.clone();
                    addrs.push(id);
                    let all: Vec<String> = addrs.iter().map(|a| a.secret()).collect();
                    write_private(&addr_path, all.join("\n").as_bytes());
                    net.set_ids(specs(&addrs));
                    net.send(&key, net::Wire::BoxAddr { code: me });
                }
                net::NetEvent::Info(m) => eprintln!("{m}"),
                _ => {}
            }
        }
        let snap = {
            let mut m = mb.lock().unwrap();
            std::mem::take(&mut m.dirty).then(|| serde_json::to_vec(&*m).unwrap_or_default())
        };
        if let Some(snap) = snap {
            write_private(&path, &snap);
        }
        let (t, r) = net.mailbox_stats();
        let line = format!("{t} enveloppe(s) gardée(s) pour {r} destinataire(s)");
        if line != last {
            println!("{line}");
            last = line;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--boite-aux-lettres") {
        run_mailbox();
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
