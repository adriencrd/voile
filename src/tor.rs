//! Tor intégré (Arti). Chaque utilisateur est joignable par un service onion dont
//! la clé est sa clé d'identité : le code ami suffit donc à trouver l'adresse .onion.
//! La clé reste en mémoire, Tor ne l'écrit jamais sur le disque.

use crate::p2p::{local_pair, AsyncLocal, LocalStream};
use arti_client::config::TorClientConfigBuilder;
use arti_client::{DataStream, TorClient};
use futures::StreamExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tor_cell::relaycell::msg::{Connected, End, EndReason};
use tor_config::ExplicitOrAuto;
use tor_hscrypto::pk::{HsId, HsIdKeypair};
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::RunningOnionService;
use tor_keymgr::config::ArtiKeystoreKind;
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::PreferredRuntime;

/// Port du service onion de chaque utilisateur.
const ONION_PORT: u16 = 47800;
/// Trouver un service onion peut être long, surtout au premier démarrage.
const DIAL_TIMEOUT: Duration = Duration::from_secs(120);

/// Où Tor garde ses données (annuaire, choix des relais ; jamais la clé).
pub enum TorDir {
    Keep(PathBuf),
    /// Effacé à l'arrêt (session éphémère).
    Temporary,
}

#[derive(Clone, PartialEq, Debug)]
pub enum TorStatus {
    /// Connexion au réseau Tor, en pourcentage.
    Connecting(u8),
    /// Connecté, mais pas encore joignable par les autres.
    Publishing,
    Ready,
    Failed(String),
}

type Client = Arc<TorClient<PreferredRuntime>>;

struct Running {
    rt: tokio::runtime::Runtime,
    client: Client,
    service: Arc<RunningOnionService>,
}

pub struct Tor {
    inner: Mutex<Option<Running>>,
    error: Arc<Mutex<Option<String>>>,
    temp: Option<PathBuf>,
}

/// Adresse .onion (sans port) d'une clé Ed25519.
pub fn onion_host(key: [u8; 32]) -> String {
    use safelog::DisplayRedacted;
    HsId::from(key).display_unredacted().to_string()
}

async fn bridge(stream: DataStream) -> std::io::Result<LocalStream> {
    let (mine, theirs) = local_pair()?;
    theirs.set_nonblocking(true)?;
    let (mut rd, mut wr) = AsyncLocal::from_std(theirs)?.into_split();
    let (mut recv, mut send) = stream.split();
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut recv, &mut wr).await;
        let _ = wr.shutdown().await;
    });
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut rd, &mut send).await;
        let _ = send.shutdown().await;
    });
    Ok(mine)
}

impl Tor {
    /// Démarre Tor sans attendre : l'état se lit avec `status`.
    pub fn start(secret: [u8; 32], dir: TorDir, on_conn: crate::p2p::OnConn) -> Result<Tor, String> {
        // Arti utilise le fournisseur cryptographique par défaut du programme. Le TLS entre relais
        // Tor n'a pas besoin d'algorithmes post-quantiques : le chiffrement de Voile passe dedans.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (base, temp) = match dir {
            TorDir::Keep(p) => (p, None),
            TorDir::Temporary => {
                let p = std::env::temp_dir().join(format!("voile-tor-{}", crate::crypto::random_id()));
                (p.clone(), Some(p))
            }
        };
        let res = Self::launch(secret, &base, on_conn);
        if res.is_err() {
            remove_temp(&temp);
        }
        let (running, error) = res?;
        Ok(Tor { inner: Mutex::new(Some(running)), error, temp })
    }

    fn launch(
        secret: [u8; 32],
        base: &Path,
        on_conn: crate::p2p::OnConn,
    ) -> Result<(Running, Arc<Mutex<Option<String>>>), String> {
        let text = |e: &dyn std::fmt::Display| e.to_string();
        std::fs::create_dir_all(base).map_err(|e| text(&e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(base, std::fs::Permissions::from_mode(0o700)).map_err(|e| text(&e))?;
        }
        let state = base.join("state");
        // État du service précédent : ses clés, gardées en mémoire, n'existent plus.
        let _ = std::fs::remove_dir_all(state.join("hss"));
        let mut cfg = TorClientConfigBuilder::from_directories(&state, base.join("cache"));
        cfg.storage().keystore().primary().kind(ExplicitOrAuto::Explicit(ArtiKeystoreKind::Ephemeral));
        cfg.address_filter().allow_onion_addrs(true);
        let cfg = cfg.build().map_err(|e| text(&e))?;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| text(&e))?;
        let error = Arc::new(Mutex::new(None));
        let (client, service) = {
            let _in_rt = rt.enter();
            let client: Client =
                TorClient::with_runtime(PreferredRuntime::current().map_err(|e| text(&e))?)
                    .config(cfg)
                    .create_unbootstrapped()
                    .map_err(|e| text(&e))?;
            let pair = tor_llcrypto::pk::ed25519::Keypair::from_bytes(&secret);
            let pair = HsIdKeypair::from(tor_llcrypto::pk::ed25519::ExpandedKeypair::from(&pair));
            let svc = OnionServiceConfigBuilder::default()
                .nickname("voile".parse().expect("nom de service"))
                .build()
                .map_err(|e| text(&e))?;
            let (service, requests) = client
                .launch_onion_service_with_hsid(svc, pair)
                .map_err(|e| text(&e))?
                .ok_or("service onion désactivé")?;
            rt.spawn(async move {
                let mut streams = Box::pin(tor_hsservice::handle_rend_requests(requests));
                while let Some(req) = streams.next().await {
                    let on_conn = on_conn.clone();
                    tokio::spawn(async move {
                        if !matches!(req.request(), IncomingStreamRequest::Begin(b) if b.port().get() == ONION_PORT) {
                            let _ = req.reject(End::new_with_reason(EndReason::DONE)).await;
                            return;
                        }
                        let Ok(stream) = req.accept(Connected::new_empty()).await else { return };
                        if let Ok(s) = bridge(stream).await {
                            std::thread::spawn(move || on_conn(s, String::new()));
                        }
                    });
                }
            });
            let (c, err) = (client.clone(), error.clone());
            rt.spawn(async move {
                // Sans réseau au démarrage, on réessaie jusqu'à y arriver.
                loop {
                    match c.bootstrap().await {
                        Ok(()) => {
                            *err.lock().unwrap() = None;
                            break;
                        }
                        Err(e) => *err.lock().unwrap() = Some(e.to_string()),
                    }
                    tokio::time::sleep(Duration::from_secs(15)).await;
                }
            });
            (client, service)
        };
        Ok((Running { rt, client, service }, error))
    }

    pub fn status(&self) -> TorStatus {
        let g = self.inner.lock().unwrap();
        let Some(r) = g.as_ref() else { return TorStatus::Failed("Tor est arrêté".into()) };
        if let Some(e) = self.error.lock().unwrap().clone() {
            return TorStatus::Failed(e);
        }
        let b = r.client.bootstrap_status();
        if !b.ready_for_traffic() {
            return TorStatus::Connecting((b.as_frac() * 100.0) as u8);
        }
        if r.service.status().state().is_fully_reachable() {
            TorStatus::Ready
        } else {
            TorStatus::Publishing
        }
    }

    /// Joint un contact par sa clé. Bloquant (appelé depuis un fil).
    pub fn dial_key(&self, key_hex: &str) -> Result<LocalStream, String> {
        let key: [u8; 32] =
            crate::crypto::unhex(key_hex).and_then(|b| b.try_into().ok()).ok_or("code ami invalide")?;
        self.dial(onion_host(key), ONION_PORT)
    }

    /// Joint « hôte:port » à travers Tor ; le nom n'est jamais résolu sur cet ordinateur.
    pub fn dial_addr(&self, addr: &str) -> Result<LocalStream, String> {
        let (host, port) = addr.rsplit_once(':').ok_or("port manquant")?;
        self.dial(host.trim_matches(['[', ']']).to_string(), port.parse().map_err(|_| "port invalide")?)
    }

    fn dial(&self, host: String, port: u16) -> Result<LocalStream, String> {
        let (tx, rx) = std::sync::mpsc::channel();
        {
            let g = self.inner.lock().unwrap();
            let r = g.as_ref().ok_or("Tor est arrêté")?;
            let client = r.client.clone();
            r.rt.spawn(async move {
                let res = match tokio::time::timeout(DIAL_TIMEOUT, client.connect((host.as_str(), port))).await {
                    Err(_) => Err("pas de réponse par Tor (hors ligne ?)".to_string()),
                    Ok(Err(e)) => Err(format!("pas joignable par Tor (hors ligne ?) : {e}")),
                    Ok(Ok(s)) => bridge(s).await.map_err(|e| e.to_string()),
                };
                let _ = tx.send(res);
            });
        }
        // Si Tor s'arrête pendant l'attente, l'envoyeur disparaît et on sort.
        rx.recv().unwrap_or_else(|_| Err("Tor est arrêté".into()))
    }

    pub fn shutdown(&self) {
        if let Some(Running { rt, client, service }) = self.inner.lock().unwrap().take() {
            drop(service);
            drop(client);
            rt.shutdown_timeout(Duration::from_secs(2));
        }
        remove_temp(&self.temp);
    }
}

impl Drop for Tor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn remove_temp(p: &Option<PathBuf>) {
    if let Some(p) = p {
        let _ = std::fs::remove_dir_all(p);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn onion_address_comes_from_the_key() {
        let key = crate::crypto::new_identity().verifying_key().to_bytes();
        let host = super::onion_host(key);
        assert!(host.ends_with("d.onion") && host.len() == 62, "{host}");
        assert_eq!(host, super::onion_host(key));
    }

    /// Tor démarré avec un dossier gardé : ni la clé, ni sa forme dérivée n'y sont écrites (demande internet).
    #[test]
    #[ignore]
    fn key_never_touches_the_disk() {
        use sha2::Digest;
        let id = crate::crypto::new_identity();
        let secret = id.to_bytes();
        let expanded = sha2::Sha512::digest(secret);
        let dir = std::env::temp_dir().join(format!("voile-tor-test-{}", crate::crypto::random_id()));
        let accept: crate::p2p::OnConn = std::sync::Arc::new(|_, _| {});
        let tor = super::Tor::start(secret, super::TorDir::Keep(dir.clone()), accept).unwrap();
        let t0 = std::time::Instant::now();
        while tor.status() != super::TorStatus::Ready {
            assert!(t0.elapsed().as_secs() < 240, "{:?}", tor.status());
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        // Arrêté d'abord : tout est écrit, et Windows interdit de lire les fichiers ouverts par Tor.
        tor.shutdown();
        drop(tor);
        let mut files = vec![];
        let mut todo = vec![dir.clone()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(d).unwrap().flatten() {
                if e.path().is_dir() { todo.push(e.path()) } else { files.push(e.path()) }
            }
        }
        assert!(!files.is_empty());
        let secret_hex = crate::crypto::hex(&secret);
        let needles = [&secret[..], &expanded[1..31], secret_hex.as_bytes()];
        for f in &files {
            let data = std::fs::read(f).unwrap();
            for n in needles {
                assert!(!data.windows(n.len()).any(|w| w == n), "clé trouvée dans {f:?}");
            }
        }
        eprintln!("{} fichiers vérifiés, aucune clé", files.len());
        let _ = std::fs::remove_dir_all(dir);
    }
}
