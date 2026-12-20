//! Pièces jointes : images (réencodées en JPEG, ce qui retire les métadonnées
//! comme la position GPS), fichiers, messages vocaux, photo de profil.

use crate::store::Attachment;
use base64::Engine;
use eframe::egui::ColorImage;
use std::io::Cursor;
use std::path::{Path, PathBuf};

/// Taille maximale d'un fichier envoyé (estimé).
pub const MAX_FILE: u64 = 8 * 1024 * 1024;
/// Plus grand côté d'une image envoyée (estimé).
pub const IMAGE_MAX_DIM: u32 = 1600;
pub const IMAGE_QUALITY: u8 = 82;
/// Photo de profil : carré de 256 px.
pub const AVATAR_DIM: u32 = 256;
/// Durée maximale d'un message vocal (estimé).
pub const MAX_VOICE_MS: u32 = 5 * 60 * 1000;
/// « À propos de moi » : 190 caractères au plus (estimé).
pub const BIO_MAX: usize = 190;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn jpeg(img: &image::DynamicImage, q: u8) -> Option<Vec<u8>> {
    let mut out = Cursor::new(Vec::new());
    let enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, q);
    img.to_rgb8().write_with_encoder(enc).ok()?;
    Some(out.into_inner())
}

fn is_image_name(name: &str) -> bool {
    let l = name.to_lowercase();
    [".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"].iter().any(|e| l.ends_with(e))
}

fn safe_name(name: &str) -> String {
    let base = Path::new(name).file_name().and_then(|n| n.to_str()).unwrap_or("fichier");
    let clean: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*'))
        .take(120)
        .collect();
    // Windows refuse les points et espaces finaux, et réserve des noms comme CON ou NUL.
    let clean = clean.trim_start_matches('.').trim_end_matches(['.', ' ']).to_string();
    let stem = clean.split('.').next().unwrap_or("").trim_end().to_uppercase();
    let numbered = (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.chars().count() == 4;
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") || numbered {
        return format!("_{clean}");
    }
    if clean.is_empty() {
        "fichier".into()
    } else {
        clean
    }
}

/// Prépare une pièce jointe à partir d'un fichier choisi ou déposé.
pub fn from_path(path: &Path) -> Result<Attachment, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    let name = safe_name(&path.to_string_lossy());
    if is_image_name(&name) && meta.len() <= 40 * 1024 * 1024 {
        if let Ok(img) = image::open(path) {
            return image_attachment(img, &name);
        }
    }
    if meta.len() > MAX_FILE {
        return Err(format!("Fichier trop lourd : {} (8 Mo au plus).", human_size(meta.len())));
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    Ok(Attachment { kind: "file".into(), name, size: bytes.len() as u64, data: B64.encode(&bytes), dur_ms: 0 })
}

/// Image réduite à 1600 px et réencodée : les métadonnées (GPS, appareil) disparaissent.
pub fn image_attachment(img: image::DynamicImage, name: &str) -> Result<Attachment, String> {
    let img = if img.width().max(img.height()) > IMAGE_MAX_DIM {
        img.resize(IMAGE_MAX_DIM, IMAGE_MAX_DIM, image::imageops::FilterType::Triangle)
    } else {
        img
    };
    let bytes = jpeg(&img, IMAGE_QUALITY).ok_or("Image illisible.")?;
    let stem = Path::new(name).file_stem().and_then(|s| s.to_str()).unwrap_or("image");
    Ok(Attachment {
        kind: "image".into(),
        name: format!("{}.jpg", safe_name(stem)),
        size: bytes.len() as u64,
        data: B64.encode(&bytes),
        dur_ms: 0,
    })
}

/// Vérifie une pièce jointe reçue.
pub fn valid(a: &Attachment) -> bool {
    matches!(a.kind.as_str(), "image" | "voice" | "file")
        && a.name.len() <= 200
        && a.data.len() as u64 <= MAX_FILE * 4 / 3 + 16
        && a.dur_ms <= MAX_VOICE_MS
}

/// Décode une image (pièce jointe ou photo de profil) pour l'afficher.
pub fn decode_image(data: &str) -> Option<ColorImage> {
    let bytes = B64.decode(data).ok()?;
    let img = image::load_from_memory(&bytes).ok()?;
    if img.width() > 4096 || img.height() > 4096 {
        return None;
    }
    let rgba = img.to_rgba8();
    Some(ColorImage::from_rgba_unmultiplied([rgba.width() as usize, rgba.height() as usize], rgba.as_raw()))
}

/// Photo de profil : recadrée au centre en carré, 256 px, JPEG.
pub fn avatar_from_path(path: &Path) -> Result<String, String> {
    let img = image::open(path).map_err(|_| "Ce fichier n'est pas une image lisible.".to_string())?;
    let side = img.width().min(img.height());
    let x = (img.width() - side) / 2;
    let y = (img.height() - side) / 2;
    let sq = img.crop_imm(x, y, side, side).resize_exact(AVATAR_DIM, AVATAR_DIM, image::imageops::FilterType::Triangle);
    let bytes = jpeg(&sq, 85).ok_or("Image illisible.")?;
    Ok(B64.encode(bytes))
}

/// Enregistre une pièce jointe dans Téléchargements, sans écraser un fichier existant.
pub fn save_to_downloads(a: &Attachment) -> Result<PathBuf, String> {
    let dir = dirs::download_dir().or_else(dirs::home_dir).ok_or("Dossier Téléchargements introuvable.")?;
    let bytes = if a.kind == "voice" {
        wav_from_mulaw(&B64.decode(&a.data).map_err(|e| e.to_string())?)
    } else {
        B64.decode(&a.data).map_err(|e| e.to_string())?
    };
    let name = if a.kind == "voice" { format!("{}.wav", safe_name(&a.name)) } else { safe_name(&a.name) };
    let p = Path::new(&name);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("fichier").to_string();
    let ext = p.extension().and_then(|s| s.to_str()).map(|e| format!(".{e}")).unwrap_or_default();
    let mut path = dir.join(&name);
    let mut i = 1;
    while path.exists() {
        path = dir.join(format!("{stem} ({i}){ext}"));
        i += 1;
    }
    std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
    // Marqué « venu d'Internet » quand le système le permet (voir guard.rs).
    crate::guard::quarantine(&path);
    Ok(path)
}

/// Message vocal : µ-law 16 kHz, comme les appels.
pub fn voice_attachment(samples: &[f32]) -> Attachment {
    let enc: Vec<u8> = samples.iter().map(|x| crate::audio::mulaw_encode(*x)).collect();
    let dur_ms = (samples.len() as u64 * 1000 / crate::audio::RATE as u64) as u32;
    Attachment {
        kind: "voice".into(),
        name: format!("message-vocal-{}", chrono::Local::now().format("%Y%m%d-%H%M%S")),
        size: enc.len() as u64,
        data: B64.encode(&enc),
        dur_ms,
    }
}

pub fn voice_samples(a: &Attachment) -> Vec<f32> {
    B64.decode(&a.data).unwrap_or_default().iter().map(|b| crate::audio::mulaw_decode(*b)).collect()
}

/// 48 barres pour dessiner la forme d'onde d'un message vocal.
pub fn waveform(samples: &[f32], bars: usize) -> Vec<f32> {
    if samples.is_empty() {
        return vec![0.05; bars];
    }
    let chunk = samples.len().div_ceil(bars).max(1);
    let v: Vec<f32> = samples.chunks(chunk).map(|c| (c.iter().map(|x| x * x).sum::<f32>() / c.len() as f32).sqrt()).collect();
    let max = v.iter().cloned().fold(0.0001f32, f32::max);
    let mut out: Vec<f32> = v.iter().map(|x| (x / max).max(0.06)).collect();
    out.resize(bars, 0.06);
    out
}

fn wav_from_mulaw(mu: &[u8]) -> Vec<u8> {
    let pcm: Vec<i16> = mu.iter().map(|b| (crate::audio::mulaw_decode(*b) * 32767.0) as i16).collect();
    let rate = crate::audio::RATE;
    let data_len = (pcm.len() * 2) as u32;
    let mut w = Vec::with_capacity(44 + data_len as usize);
    w.extend_from_slice(b"RIFF");
    w.extend_from_slice(&(36 + data_len).to_le_bytes());
    w.extend_from_slice(b"WAVEfmt ");
    w.extend_from_slice(&16u32.to_le_bytes());
    w.extend_from_slice(&1u16.to_le_bytes());
    w.extend_from_slice(&1u16.to_le_bytes());
    w.extend_from_slice(&rate.to_le_bytes());
    w.extend_from_slice(&(rate * 2).to_le_bytes());
    w.extend_from_slice(&2u16.to_le_bytes());
    w.extend_from_slice(&16u16.to_le_bytes());
    w.extend_from_slice(b"data");
    w.extend_from_slice(&data_len.to_le_bytes());
    for s in pcm {
        w.extend_from_slice(&s.to_le_bytes());
    }
    w
}

pub fn human_size(n: u64) -> String {
    if n >= 1024 * 1024 {
        format!("{:.1} Mo", n as f64 / 1048576.0)
    } else if n >= 1024 {
        format!("{:.0} Ko", n as f64 / 1024.0)
    } else {
        format!("{n} o")
    }
}

pub fn fmt_dur(ms: u32) -> String {
    let s = ms / 1000;
    format!("{}:{:02}", s / 60, s % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_is_reencoded_and_shrunk() {
        let img = image::DynamicImage::ImageRgb8(image::RgbImage::from_fn(3000, 2000, |x, _| image::Rgb([(x % 256) as u8, 40, 90])));
        let a = image_attachment(img, "vacances.png").unwrap();
        assert_eq!(a.kind, "image");
        assert_eq!(a.name, "vacances.jpg");
        let back = decode_image(&a.data).unwrap();
        assert_eq!(back.size, [1600, 1067]);
        assert!(valid(&a));
    }

    #[test]
    fn voice_roundtrip() {
        let s: Vec<f32> = (0..16000).map(|i| (i as f32 * 0.05).sin() * 0.4).collect();
        let a = voice_attachment(&s);
        assert_eq!(a.dur_ms, 1000);
        assert_eq!(voice_samples(&a).len(), 16000);
        assert_eq!(waveform(&voice_samples(&a), 48).len(), 48);
    }

    #[test]
    fn names_are_sanitized() {
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name(".cache"), "cache");
        assert_eq!(safe_name("nul.txt"), "_nul.txt");
        assert_eq!(safe_name("COM1"), "_COM1");
        assert_eq!(safe_name("a?b*c.png. "), "abc.png");
    }
}
