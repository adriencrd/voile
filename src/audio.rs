//! Appels vocaux : capture du micro, détection de la voix (VAD) ou
//! appuyer-pour-parler (PTT), trames de 20 ms en µ-law 16 kHz, mixage des
//! interlocuteurs avec un volume par personne.

use crate::net::{NetHandle, Wire};
use base64::Engine;
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Fréquence de transport (Discord : Opus 48 kHz ; ici µ-law 16 kHz).
pub const RATE: u32 = 16_000;
/// Trame de 20 ms (Discord : 960 échantillons à 48 kHz, `_validate_celt_decoder` 0x189ec0).
pub const FRAME_MS: u32 = 20;
pub const FRAME: usize = (RATE * FRAME_MS / 1000) as usize;
/// Un interlocuteur « parle » encore 1,0 s après son dernier paquet (`RemoteUser::UpdateIsSpeaking` 0x91c348).
pub const REMOTE_SPEAKING_HOLD: Duration = Duration::from_millis(1000);
/// Seuil VAD par défaut (estimé).
pub const DEFAULT_VAD_DB: f32 = -60.0;
/// Traîne VAD : 25 trames de 20 ms (estimé).
pub const VAD_TRAILING: Duration = Duration::from_millis(25 * FRAME_MS as u64);
/// Amorce VAD : trames gardées avant le début de la parole (estimé).
pub const VAD_LEADING_FRAMES: usize = 5;
/// Délai de relâchement PTT (estimé).
pub const PTT_RELEASE: Duration = Duration::from_millis(20);
/// Volume par personne : 0 à 200 % (estimé).
pub const MAX_VOLUME: f32 = 2.0;
/// Tampon de lecture : démarrage à 60 ms, plafond 300 ms pour garder peu de latence.
const PRIME: usize = (RATE as usize) * 60 / 1000;
const MAX_BUF: usize = (RATE as usize) * 300 / 1000;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

// --- G.711 µ-law ------------------------------------------------------------

pub fn mulaw_encode(x: f32) -> u8 {
    const BIAS: i32 = 0x84;
    const CLIP: i32 = 32635;
    let mut s = (x.clamp(-1.0, 1.0) * 32767.0) as i32;
    let sign = if s < 0 { 0x80 } else { 0 };
    if s < 0 {
        s = -s;
    }
    s = s.min(CLIP) + BIAS;
    let mut exp = 7;
    let mut mask = 0x4000;
    while exp > 0 && (s & mask) == 0 {
        exp -= 1;
        mask >>= 1;
    }
    let mant = (s >> (exp + 3)) & 0x0F;
    !(sign | (exp << 4) | mant) as u8
}

pub fn mulaw_decode(b: u8) -> f32 {
    let b = !b as i32;
    let sign = b & 0x80;
    let exp = (b >> 4) & 0x07;
    let mant = b & 0x0F;
    let mut s = ((mant << 3) + 0x84) << exp;
    s -= 0x84;
    let v = if sign != 0 { -s } else { s };
    v as f32 / 32768.0
}

/// Niveau d'une trame en dBFS.
pub fn level_db(frame: &[f32]) -> f32 {
    if frame.is_empty() {
        return -100.0;
    }
    let rms = (frame.iter().map(|x| x * x).sum::<f32>() / frame.len() as f32).sqrt();
    (20.0 * rms.max(1e-5).log10()).max(-100.0)
}

/// Règle VAD de Discord : le niveau ≥ seuil pose `dernier_son` (`OnPreEncode` 0x883704) ;
/// on parle tant que `maintenant − dernier_son < traîne` (`IsSpeaking` 0x883754).
pub fn vad_speaking(last_voice: Option<Instant>, now: Instant, trailing: Duration) -> bool {
    last_voice.map(|t| now.duration_since(t) < trailing).unwrap_or(false)
}

// --- État partagé -----------------------------------------------------------

struct Remote {
    buf: VecDeque<f32>,
    pos: f64,
    primed: bool,
    last: Instant,
}

pub struct Shared {
    pub muted: AtomicBool,
    pub deaf: AtomicBool,
    pub ptt_mode: AtomicBool,
    pub ptt_down: AtomicBool,
    ptt_released: Mutex<Option<Instant>>,
    pub threshold_db: Mutex<f32>,
    /// Niveau du micro × 100, pour l'indicateur.
    level: AtomicU32,
    pub speaking: AtomicBool,
    room: Mutex<String>,
    pub targets: Mutex<Vec<String>>,
    remotes: Mutex<HashMap<String, Remote>>,
    volumes: Mutex<HashMap<String, f32>>,
}

impl Shared {
    fn ptt_active(&self, now: Instant) -> bool {
        if self.ptt_down.load(Ordering::Relaxed) {
            return true;
        }
        self.ptt_released.lock().unwrap().map(|t| now.duration_since(t) < PTT_RELEASE).unwrap_or(false)
    }
}

pub struct Voice {
    pub room: String,
    pub sh: Arc<Shared>,
    _input: Option<cpal::Stream>,
    _output: Option<cpal::Stream>,
    pub error: Option<String>,
    started: Instant,
}

impl Voice {
    /// Rejoint un salon : ouvre le micro et la sortie audio.
    pub fn join(room: &str, net: Option<NetHandle>, threshold_db: f32, ptt: bool) -> Voice {
        let sh = Arc::new(Shared {
            muted: AtomicBool::new(false),
            deaf: AtomicBool::new(false),
            ptt_mode: AtomicBool::new(ptt),
            ptt_down: AtomicBool::new(false),
            ptt_released: Mutex::new(None),
            threshold_db: Mutex::new(threshold_db),
            level: AtomicU32::new(0),
            speaking: AtomicBool::new(false),
            room: Mutex::new(room.to_string()),
            targets: Mutex::new(vec![]),
            remotes: Mutex::new(HashMap::new()),
            volumes: Mutex::new(HashMap::new()),
        });
        let mut v = Voice {
            room: room.to_string(),
            sh: sh.clone(),
            _input: None,
            _output: None,
            error: None,
            started: Instant::now(),
        };
        let host = cpal::default_host();
        let (ftx, frx) = channel::<Vec<f32>>();
        match host.default_input_device() {
            Some(dev) => match open_input(&dev, ftx) {
                Ok(s) => v._input = Some(s),
                Err(e) => v.error = Some(format!("Micro indisponible : {e}")),
            },
            None => v.error = Some("Aucun micro trouvé.".into()),
        }
        match host.default_output_device() {
            Some(dev) => match open_output(&dev, sh.clone()) {
                Ok(s) => v._output = Some(s),
                Err(e) => v.error = Some(format!("Sortie audio indisponible : {e}")),
            },
            None => v.error = Some("Aucune sortie audio trouvée.".into()),
        }
        std::thread::spawn(move || encoder_loop(frx, sh, net));
        v
    }

    pub fn set_targets(&self, keys: Vec<String>) {
        *self.sh.targets.lock().unwrap() = keys;
    }

    pub fn set_ptt(&self, down: bool) {
        let was = self.sh.ptt_down.swap(down, Ordering::Relaxed);
        if was && !down {
            *self.sh.ptt_released.lock().unwrap() = Some(Instant::now());
        }
    }

    pub fn level(&self) -> f32 {
        self.sh.level.load(Ordering::Relaxed) as f32 / -100.0
    }

    pub fn speaking(&self) -> bool {
        self.sh.speaking.load(Ordering::Relaxed)
    }

    pub fn remote_speaking(&self, key: &str) -> bool {
        self.sh
            .remotes
            .lock()
            .unwrap()
            .get(key)
            .map(|r| r.last.elapsed() < REMOTE_SPEAKING_HOLD)
            .unwrap_or(false)
    }

    pub fn volume(&self, key: &str) -> f32 {
        *self.sh.volumes.lock().unwrap().get(key).unwrap_or(&1.0)
    }

    pub fn set_volume(&self, key: &str, v: f32) {
        self.sh.volumes.lock().unwrap().insert(key.to_string(), v.clamp(0.0, MAX_VOLUME));
    }

    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    /// Fonction à brancher sur le réseau : reçoit les trames des autres.
    pub fn sink(&self) -> Box<dyn Fn(&str, &str, u32, &str) + Send> {
        let sh = self.sh.clone();
        Box::new(move |from, room, _seq, data| {
            if *sh.room.lock().unwrap() != room || !sh.targets.lock().unwrap().iter().any(|k| k == from) {
                return;
            }
            let Ok(bytes) = B64.decode(data) else { return };
            if bytes.len() > FRAME * 2 {
                return;
            }
            let mut rs = sh.remotes.lock().unwrap();
            let r = rs.entry(from.to_string()).or_insert_with(|| Remote {
                buf: VecDeque::new(),
                pos: 0.0,
                primed: false,
                last: Instant::now(),
            });
            r.last = Instant::now();
            r.buf.extend(bytes.iter().map(|b| mulaw_decode(*b)));
            while r.buf.len() > MAX_BUF {
                r.buf.pop_front();
            }
        })
    }
}

fn open_input(dev: &cpal::Device, ftx: Sender<Vec<f32>>) -> Result<cpal::Stream, String> {
    let cfg = dev.default_input_config().map_err(|e| e.to_string())?;
    let rate = cfg.sample_rate().0 as u64;
    let ch = cfg.channels() as usize;
    let fmt = cfg.sample_format();
    let config: cpal::StreamConfig = cfg.into();
    // Ramène le micro à 16 kHz mono en moyennant (filtre en créneau).
    let mut acc = 0.0f32;
    let mut n = 0u32;
    let mut phase = 0u64;
    let mut frame: Vec<f32> = Vec::with_capacity(FRAME);
    let mut push = move |mono: f32| {
        acc += mono;
        n += 1;
        phase += RATE as u64;
        if phase >= rate {
            phase -= rate;
            frame.push(acc / n as f32);
            acc = 0.0;
            n = 0;
            if frame.len() == FRAME {
                let _ = ftx.send(std::mem::replace(&mut frame, Vec::with_capacity(FRAME)));
            }
        }
    };
    let err = |e| eprintln!("micro : {e}");
    let stream = match fmt {
        cpal::SampleFormat::F32 => dev.build_input_stream(
            &config,
            move |d: &[f32], _: &_| {
                for c in d.chunks(ch) {
                    push(c.iter().sum::<f32>() / ch as f32);
                }
            },
            err,
            None,
        ),
        cpal::SampleFormat::I16 => dev.build_input_stream(
            &config,
            move |d: &[i16], _: &_| {
                for c in d.chunks(ch) {
                    push(c.iter().map(|x| *x as f32 / 32768.0).sum::<f32>() / ch as f32);
                }
            },
            err,
            None,
        ),
        other => return Err(format!("format {other:?} non géré")),
    }
    .map_err(|e| e.to_string())?;
    stream.play().map_err(|e| e.to_string())?;
    Ok(stream)
}

fn open_output(dev: &cpal::Device, sh: Arc<Shared>) -> Result<cpal::Stream, String> {
    let cfg = dev.default_output_config().map_err(|e| e.to_string())?;
    let rate = cfg.sample_rate().0 as f64;
    let ch = cfg.channels() as usize;
    let fmt = cfg.sample_format();
    let config: cpal::StreamConfig = cfg.into();
    let step = RATE as f64 / rate;
    let mix = move |out: &mut dyn FnMut(usize, f32), frames: usize| {
        let deaf = sh.deaf.load(Ordering::Relaxed);
        let vols = sh.volumes.lock().unwrap().clone();
        let mut rs = sh.remotes.lock().unwrap();
        for i in 0..frames {
            let mut s = 0.0f32;
            for (k, r) in rs.iter_mut() {
                if !r.primed {
                    if r.buf.len() >= PRIME {
                        r.primed = true;
                    } else {
                        continue;
                    }
                }
                if r.buf.len() < 2 {
                    r.primed = false;
                    continue;
                }
                let a = r.buf[0];
                let b = r.buf[1];
                let v = a + (b - a) * r.pos as f32;
                r.pos += step;
                while r.pos >= 1.0 && r.buf.len() > 1 {
                    r.buf.pop_front();
                    r.pos -= 1.0;
                }
                s += v * vols.get(k).copied().unwrap_or(1.0);
            }
            out(i, if deaf { 0.0 } else { s.clamp(-1.0, 1.0) });
        }
    };
    let err = |e| eprintln!("sortie audio : {e}");
    let stream = match fmt {
        cpal::SampleFormat::F32 => dev.build_output_stream(
            &config,
            move |d: &mut [f32], _: &_| {
                let frames = d.len() / ch;
                mix(&mut |i, v| d[i * ch..(i + 1) * ch].iter_mut().for_each(|x| *x = v), frames);
            },
            err,
            None,
        ),
        cpal::SampleFormat::I16 => dev.build_output_stream(
            &config,
            move |d: &mut [i16], _: &_| {
                let frames = d.len() / ch;
                mix(&mut |i, v| d[i * ch..(i + 1) * ch].iter_mut().for_each(|x| *x = (v * 32767.0) as i16), frames);
            },
            err,
            None,
        ),
        other => return Err(format!("format {other:?} non géré")),
    }
    .map_err(|e| e.to_string())?;
    stream.play().map_err(|e| e.to_string())?;
    Ok(stream)
}

// --- Messages vocaux ---------------------------------------------------------

/// Enregistre le micro (16 kHz mono) jusqu'à l'arrêt.
pub struct Recorder {
    _stream: cpal::Stream,
    samples: Arc<Mutex<Vec<f32>>>,
    level: Arc<AtomicU32>,
    pub started: Instant,
}

impl Recorder {
    pub fn start() -> Result<Recorder, String> {
        let dev = cpal::default_host().default_input_device().ok_or("Aucun micro trouvé.")?;
        let (tx, rx) = channel::<Vec<f32>>();
        let stream = open_input(&dev, tx)?;
        let samples = Arc::new(Mutex::new(Vec::new()));
        let level = Arc::new(AtomicU32::new(10_000));
        let (s2, l2) = (samples.clone(), level.clone());
        std::thread::spawn(move || {
            while let Ok(f) = rx.recv() {
                l2.store((-level_db(&f) * 100.0) as u32, Ordering::Relaxed);
                s2.lock().unwrap().extend_from_slice(&f);
            }
        });
        Ok(Recorder { _stream: stream, samples, level, started: Instant::now() })
    }

    pub fn elapsed_ms(&self) -> u32 {
        self.started.elapsed().as_millis() as u32
    }

    pub fn level(&self) -> f32 {
        self.level.load(Ordering::Relaxed) as f32 / -100.0
    }

    /// Arrête et renvoie l'enregistrement.
    pub fn finish(self) -> Vec<f32> {
        let s = self.samples.clone();
        drop(self);
        std::thread::sleep(Duration::from_millis(60));
        let v = std::mem::take(&mut *s.lock().unwrap());
        v
    }
}

/// Lit un message vocal (16 kHz) sur la sortie par défaut.
pub struct Player {
    _stream: cpal::Stream,
    pos: Arc<AtomicU32>,
    len: usize,
}

impl Player {
    pub fn play(samples: Vec<f32>) -> Result<Player, String> {
        let dev = cpal::default_host().default_output_device().ok_or("Aucune sortie audio.")?;
        let cfg = dev.default_output_config().map_err(|e| e.to_string())?;
        let rate = cfg.sample_rate().0 as f64;
        let ch = cfg.channels() as usize;
        let fmt = cfg.sample_format();
        let config: cpal::StreamConfig = cfg.into();
        let len = samples.len();
        let pos = Arc::new(AtomicU32::new(0));
        let p2 = pos.clone();
        let step = RATE as f64 / rate;
        let mut t = 0.0f64;
        let mut next = move || -> f32 {
            let i = t as usize;
            t += step;
            p2.store(i.min(len) as u32, Ordering::Relaxed);
            if i + 1 < len {
                let f = (t - step - i as f64) as f32;
                samples[i] + (samples[i + 1] - samples[i]) * f.clamp(0.0, 1.0)
            } else {
                0.0
            }
        };
        let err = |e| eprintln!("lecture : {e}");
        let stream = match fmt {
            cpal::SampleFormat::F32 => dev.build_output_stream(
                &config,
                move |d: &mut [f32], _: &_| {
                    for c in d.chunks_mut(ch) {
                        let v = next();
                        c.iter_mut().for_each(|x| *x = v);
                    }
                },
                err,
                None,
            ),
            cpal::SampleFormat::I16 => dev.build_output_stream(
                &config,
                move |d: &mut [i16], _: &_| {
                    for c in d.chunks_mut(ch) {
                        let v = (next() * 32767.0) as i16;
                        c.iter_mut().for_each(|x| *x = v);
                    }
                },
                err,
                None,
            ),
            other => return Err(format!("format {other:?} non géré")),
        }
        .map_err(|e| e.to_string())?;
        stream.play().map_err(|e| e.to_string())?;
        Ok(Player { _stream: stream, pos, len })
    }

    /// Avancement de 0 à 1.
    pub fn progress(&self) -> f32 {
        if self.len == 0 {
            1.0
        } else {
            self.pos.load(Ordering::Relaxed) as f32 / self.len as f32
        }
    }

    pub fn done(&self) -> bool {
        self.progress() >= 0.999
    }
}

/// Détection de la voix, amorce, encodage et envoi chiffré à chaque participant.
fn encoder_loop(frx: Receiver<Vec<f32>>, sh: Arc<Shared>, net: Option<NetHandle>) {
    let mut last_voice: Option<Instant> = None;
    let mut leading: VecDeque<Vec<u8>> = VecDeque::new();
    let mut was_speaking = false;
    let mut seq: u32 = 0;
    while let Ok(frame) = frx.recv() {
        if Arc::strong_count(&sh) == 1 {
            break; // l'appel est terminé
        }
        let now = Instant::now();
        let lvl = level_db(&frame);
        sh.level.store((-lvl * 100.0) as u32, Ordering::Relaxed);
        if lvl >= *sh.threshold_db.lock().unwrap() {
            last_voice = Some(now);
        }
        let speaking = if sh.ptt_mode.load(Ordering::Relaxed) {
            sh.ptt_active(now)
        } else {
            vad_speaking(last_voice, now, VAD_TRAILING)
        };
        let silenced = sh.muted.load(Ordering::Relaxed) || sh.deaf.load(Ordering::Relaxed);
        let active = speaking && !silenced;
        sh.speaking.store(active, Ordering::Relaxed);
        let enc: Vec<u8> = frame.iter().map(|x| mulaw_encode(*x)).collect();
        let Some(net) = &net else { continue };
        let targets = sh.targets.lock().unwrap().clone();
        let room = sh.room.lock().unwrap().clone();
        let mut send = |bytes: &[u8]| {
            seq = seq.wrapping_add(1);
            let data = B64.encode(bytes);
            for k in &targets {
                net.send(k, Wire::Audio { room: room.clone(), seq, data: data.clone() });
            }
        };
        if active {
            if !was_speaking && !sh.ptt_mode.load(Ordering::Relaxed) {
                for f in leading.drain(..) {
                    send(&f);
                }
            }
            send(&enc);
        } else {
            leading.push_back(enc);
            while leading.len() > VAD_LEADING_FRAMES {
                leading.pop_front();
            }
        }
        was_speaking = active;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mulaw_roundtrip() {
        for x in [-0.9f32, -0.3, -0.01, 0.0, 0.02, 0.5, 0.95] {
            let y = mulaw_decode(mulaw_encode(x));
            assert!((x - y).abs() < 0.03, "{x} -> {y}");
        }
    }

    #[test]
    fn vad_rule() {
        let t0 = Instant::now();
        assert!(!vad_speaking(None, t0, VAD_TRAILING));
        assert!(vad_speaking(Some(t0), t0 + Duration::from_millis(499), VAD_TRAILING));
        assert!(!vad_speaking(Some(t0), t0 + Duration::from_millis(500), VAD_TRAILING));
        assert_eq!(FRAME, 320);
    }

    #[test]
    fn levels() {
        assert!(level_db(&[0.0; 320]) <= -99.0);
        let loud: Vec<f32> = (0..320).map(|i| if i % 2 == 0 { 0.5 } else { -0.5 }).collect();
        assert!((level_db(&loud) - (-6.02)).abs() < 0.1);
    }
}
