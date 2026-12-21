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
use std::sync::Arc;
use std::time::Duration;

pub const ALPN: &[u8] = b"voile/2";
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Socket locale qui relie un flux iroh au reste de l'application.
#[cfg(unix)]
pub type LocalStream = std::os::unix::net::UnixStream;
#[cfg(not(unix))]
pub type LocalStream = std::net::TcpStream;
#[cfg(unix)]
pub type AsyncLocal = tokio::net::UnixStream;
#[cfg(not(unix))]
pub type AsyncLocal = tokio::net::TcpStream;

#[cfg(unix)]
pub fn local_pair() -> std::io::Result<(LocalStream, LocalStream)> {
    LocalStream::pair()
}

/// Windows : paire TCP sur 127.0.0.1. Un autre programme pourrait s'y connecter
/// avant nous : on n'accepte que notre propre bout, reconnu à son adresse.
#[cfg(any(not(unix), test))]
fn loopback_pair() -> std::io::Result<(std::net::TcpStream, std::net::TcpStream)> {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    let mine = std::net::TcpStream::connect(l.local_addr()?)?;
    let me = mine.local_addr()?;
    for _ in 0..64 {
        let (theirs, from) = l.accept()?;
        if from == me {
            mine.set_nodelay(true)?;
            theirs.set_nodelay(true)?;
            return Ok((mine, theirs));
        }
    }
    Err(std::io::Error::other("socket locale occupée"))
}

#[cfg(not(unix))]
pub fn local_pair() -> std::io::Result<(LocalStream, LocalStream)> {
    loopback_pair()
}

pub type OnConn = Arc<dyn Fn(LocalStream, String) + Send + Sync>;

pub struct P2p {
    ep: Endpoint,
}

/// Moteur commun à tous les points d'accès (un par identité).
fn rt() -> &'static tokio::runtime::Runtime {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(|| tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("tokio"))
}

fn hex_id(id: &EndpointId) -> String {
    crate::crypto::hex(id.as_bytes())
}

/// Relie un flux iroh bidirectionnel à une socket locale ; renvoie l'autre bout.
async fn bridge(
    conn: iroh::endpoint::Connection,
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
) -> std::io::Result<LocalStream> {
    let (mine, theirs) = local_pair()?;
    theirs.set_nonblocking(true)?;
    let t = AsyncLocal::from_std(theirs)?;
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
        let ep = rt().block_on(async {
            let mut b = Endpoint::builder(presets::N0)
                .secret_key(SecretKey::from_bytes(&secret))
                .alpns(vec![ALPN.to_vec()]);
            if hide_ip {
                b = b.clear_ip_transports();
            }
            b.bind().await.map_err(|e| e.to_string())
        })?;
        let acc = ep.clone();
        rt().spawn(async move {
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
        Ok(P2p { ep })
    }

    /// Joint un contact par sa clé, où qu'il soit. Bloquant (appelé depuis un fil).
    pub fn dial(&self, key_hex: &str) -> Result<LocalStream, String> {
        let bytes: [u8; 32] = crate::crypto::unhex(key_hex)
            .and_then(|b| b.try_into().ok())
            .ok_or("code ami invalide")?;
        let id = EndpointId::from_bytes(&bytes).map_err(|e| e.to_string())?;
        let ep = self.ep.clone();
        rt().block_on(async move {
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
        let _ = rt().block_on(async move {
            tokio::time::timeout(Duration::from_secs(2), ep.close()).await
        });
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    #[test]
    fn loopback_pair_is_connected() {
        let (mut a, mut b) = super::loopback_pair().unwrap();
        a.write_all(b"salut").unwrap();
        let mut buf = [0u8; 5];
        b.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"salut");
        b.write_all(b"ok").unwrap();
        a.read_exact(&mut buf[..2]).unwrap();
        assert_eq!(&buf[..2], b"ok");
    }
}
