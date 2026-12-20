//! Caméra et partage d'écran : images JPEG envoyées, chiffrées, à chaque
//! participant de l'appel. Cadence et taille : estimées.

use crate::audio::Shared as VoiceShared;
use crate::net::{NetHandle, Wire};
use base64::Engine;
use eframe::egui::ColorImage;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const KIND_SCREEN: u8 = 1;
pub const KIND_CAMERA: u8 = 2;
/// Partage d'écran : 5 images/s, 1280 px de large au plus (estimé).
pub const SCREEN_FPS: u64 = 5;
pub const SCREEN_MAX_W: u32 = 1280;
/// Caméra : 10 images/s, 640 px de large au plus (estimé).
pub const CAMERA_FPS: u64 = 10;
pub const CAMERA_MAX_W: u32 = 640;
pub const JPEG_QUALITY: u8 = 60;
/// Une vidéo sans nouvelle image depuis 3 s disparaît.
pub const STALE: Duration = Duration::from_secs(3);

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

pub struct VideoSender {
    stop: Arc<AtomicBool>,
    pub preview: Arc<Mutex<Option<ColorImage>>>,
    pub error: Arc<Mutex<Option<String>>>,
}

impl Drop for VideoSender {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn to_color_image(img: &image::RgbaImage) -> ColorImage {
    ColorImage::from_rgba_unmultiplied([img.width() as usize, img.height() as usize], img.as_raw())
}

fn shrink(img: image::RgbaImage, max_w: u32) -> image::RgbaImage {
    if img.width() <= max_w {
        return img;
    }
    let h = (img.height() as u64 * max_w as u64 / img.width() as u64).max(1) as u32;
    image::imageops::thumbnail(&img, max_w, h)
}

fn jpeg(img: &image::RgbaImage) -> Option<Vec<u8>> {
    let rgb = image::DynamicImage::ImageRgba8(img.clone()).to_rgb8();
    let mut out = Cursor::new(Vec::new());
    let enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, JPEG_QUALITY);
    rgb.write_with_encoder(enc).ok()?;
    Some(out.into_inner())
}

/// Décode une image reçue.
pub fn decode(data: &str) -> Option<ColorImage> {
    let bytes = B64.decode(data).ok()?;
    if bytes.len() > 2 * 1024 * 1024 {
        return None;
    }
    let img = image::load_from_memory_with_format(&bytes, image::ImageFormat::Jpeg).ok()?;
    if img.width() > 4096 || img.height() > 4096 {
        return None;
    }
    Some(to_color_image(&img.to_rgba8()))
}

pub fn start(kind: u8, room: String, voice: Arc<VoiceShared>, net: Option<NetHandle>) -> VideoSender {
    let s = VideoSender {
        stop: Arc::new(AtomicBool::new(false)),
        preview: Arc::new(Mutex::new(None)),
        error: Arc::new(Mutex::new(None)),
    };
    let (stop, preview, error) = (s.stop.clone(), s.preview.clone(), s.error.clone());
    std::thread::spawn(move || {
        let (fps, max_w) = if kind == KIND_SCREEN { (SCREEN_FPS, SCREEN_MAX_W) } else { (CAMERA_FPS, CAMERA_MAX_W) };
        let mut grab: Box<dyn FnMut() -> Result<image::RgbaImage, String>> = if kind == KIND_SCREEN {
            Box::new(screen_grabber())
        } else {
            match camera_grabber() {
                Ok(g) => g,
                Err(e) => {
                    *error.lock().unwrap() = Some(e);
                    return;
                }
            }
        };
        let period = Duration::from_millis(1000 / fps);
        while !stop.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            match grab() {
                Ok(img) => {
                    let img = shrink(img, max_w);
                    if let (Some(net), Some(j)) = (&net, jpeg(&img)) {
                        let data = B64.encode(j);
                        let targets = voice.targets.lock().unwrap().clone();
                        for k in targets {
                            net.send(&k, Wire::Video { room: room.clone(), kind, data: data.clone() });
                        }
                    }
                    *preview.lock().unwrap() = Some(to_color_image(&img));
                }
                Err(e) => {
                    *error.lock().unwrap() = Some(e);
                    break;
                }
            }
            if let Some(rest) = period.checked_sub(t0.elapsed()) {
                std::thread::sleep(rest);
            }
        }
    });
    s
}

fn screen_grabber() -> impl FnMut() -> Result<image::RgbaImage, String> {
    move || {
        let monitors = xcap::Monitor::all().map_err(|e| format!("Écran inaccessible : {e}"))?;
        let m = monitors
            .iter()
            .find(|m| m.is_primary().unwrap_or(false))
            .or(monitors.first())
            .ok_or("Aucun écran trouvé.")?;
        let img = m.capture_image().map_err(|e| {
            if cfg!(target_os = "macos") {
                format!("Capture d'écran refusée : autorisez Voile dans Réglages Système › Confidentialité › Enregistrement de l'écran ({e})")
            } else {
                format!("Capture d'écran impossible : {e}")
            }
        })?;
        Ok(image::RgbaImage::from_raw(img.width(), img.height(), img.into_raw()).ok_or("image invalide")?)
    }
}

fn camera_grabber() -> Result<Box<dyn FnMut() -> Result<image::RgbaImage, String>>, String> {
    use nokhwa::pixel_format::RgbFormat;
    use nokhwa::utils::{CameraIndex, RequestedFormat, RequestedFormatType};
    #[cfg(target_os = "macos")]
    {
        let (tx, rx) = std::sync::mpsc::channel();
        nokhwa::nokhwa_initialize(move |ok| {
            let _ = tx.send(ok);
        });
        if !rx.recv_timeout(Duration::from_secs(30)).unwrap_or(false) {
            return Err("Caméra refusée : autorisez Voile dans Réglages Système › Confidentialité › Caméra.".into());
        }
    }
    let fmt = RequestedFormat::new::<RgbFormat>(RequestedFormatType::AbsoluteHighestFrameRate);
    let mut cam = nokhwa::Camera::new(CameraIndex::Index(0), fmt).map_err(|e| format!("Caméra indisponible : {e}"))?;
    cam.open_stream().map_err(|e| format!("Caméra indisponible : {e}"))?;
    Ok(Box::new(move || {
        let buf = cam.frame().map_err(|e| format!("Caméra : {e}"))?;
        let rgb = buf.decode_image::<RgbFormat>().map_err(|e| format!("Caméra : {e}"))?;
        Ok(image::DynamicImage::ImageRgb8(
            image::RgbImage::from_raw(rgb.width(), rgb.height(), rgb.into_raw()).ok_or("image invalide")?,
        )
        .to_rgba8())
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jpeg_roundtrip_and_shrink() {
        let img = image::RgbaImage::from_fn(2000, 1000, |x, y| image::Rgba([(x % 255) as u8, (y % 255) as u8, 90, 255]));
        let small = shrink(img, SCREEN_MAX_W);
        assert_eq!((small.width(), small.height()), (1280, 640));
        let data = B64.encode(jpeg(&small).unwrap());
        let back = decode(&data).unwrap();
        assert_eq!(back.size, [1280, 640]);
    }
}
