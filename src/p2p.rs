//! Connexion automatique entre appareils, à travers les box internet, en
//! n'utilisant que la clé publique du contact (iroh : QUIC, perçage de NAT,
//! relais publics en secours). Aucune adresse IP n'est publiée : seule l'URL
//! du relais l'est. Le transport iroh négocie déjà X25519+ML-KEM-768 ; notre
//! propre poignée de main hybride post-quantique passe par-dessus.
//!
//! Chaque connexion iroh est reliée à une paire de sockets locales, si bien
//! que le reste de l'application la lit et l'écrit comme une connexion TCP.

use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointId, SecretKey};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

pub const ALPN: &[u8] = b"voile/2";
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(30);

pub type OnConn = Arc<dyn Fn(UnixStream, String) + Send + Sync>;

pub struct P2p {
    ep: Endpoint,
    rt: Arc<tokio::runtime::Runtime>,
}

fn hex_id(id: &EndpointId) -> String {
    crate::crypto::hex(id.as_bytes())
}

/// Relie un flux iroh bidirectionnel à une socket locale ; renvoie l'autre bout.
async fn bridge(
    conn: iroh::endpoint::Connection,
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
) -> std::io::Result<UnixStream> {
    let (mine, theirs) = UnixStream::pair()?;
    theirs.set_nonblocking(true)?;
    let t = tokio::net::UnixStream::from_std(theirs)?;
    let (mut rd, mut wr) = t.into_split();
    let c1 = conn.clone();
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut recv, &mut wr).await;
        drop(wr);
        c1.close(0u32.into(), b"fin");
    });
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut rd, &mut send).await;
        let _ = send.finish();
        tokio::time::sleep(Duration::from_millis(200)).await;
        conn.close(0u32.into(), b"fin");
    });
    Ok(mine)
}

impl P2p {
    /// Démarre le point d'accès. `hide_ip` : tout passe par le relais, les
    /// contacts ne voient jamais votre adresse IP.
    pub fn start(secret: [u8; 32], hide_ip: bool, on_conn: OnConn) -> Result<P2p, String> {
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?,
        );
        let ep = rt.block_on(async {
            let mut b = Endpoint::builder(presets::N0)
                .secret_key(SecretKey::from_bytes(&secret))
                .alpns(vec![ALPN.to_vec()]);
            if hide_ip {
                b = b.clear_ip_transports();
            }
            b.bind().await.map_err(|e| e.to_string())
        })?;
        let acc = ep.clone();
        rt.spawn(async move {
            while let Some(incoming) = acc.accept().await {
                let on_conn = on_conn.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    let who = hex_id(&conn.remote_id());
                    let Ok(Ok((send, recv))) = tokio::time::timeout(DIAL_TIMEOUT, conn.accept_bi()).await else {
                        return;
                    };
                    if let Ok(s) = bridge(conn, send, recv).await {
                        std::thread::spawn(move || on_conn(s, who));
                    }
                });
            }
        });
        Ok(P2p { ep, rt })
    }

    /// Joint un contact par sa clé, où qu'il soit. Bloquant (appelé depuis un fil).
    pub fn dial(&self, key_hex: &str) -> Result<UnixStream, String> {
        let bytes: [u8; 32] = crate::crypto::unhex(key_hex)
            .and_then(|b| b.try_into().ok())
            .ok_or("code ami invalide")?;
        let id = EndpointId::from_bytes(&bytes).map_err(|e| e.to_string())?;
        let ep = self.ep.clone();
        self.rt.block_on(async move {
            let conn = tokio::time::timeout(DIAL_TIMEOUT, ep.connect(id, ALPN))
                .await
                .map_err(|_| "pas de réponse (hors ligne ?)".to_string())?
                .map_err(|e| e.to_string())?;
            let (send, recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            bridge(conn, send, recv).await.map_err(|e| e.to_string())
        })
    }

    pub fn shutdown(&self) {
        let ep = self.ep.clone();
        let _ = self.rt.block_on(async move {
            tokio::time::timeout(Duration::from_secs(2), ep.close()).await
        });
    }
}
