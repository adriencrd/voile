//! Protections locales : inactivité de l'ordinateur, fichiers dangereux, quarantaine macOS.

use std::path::Path;

/// Secondes écoulées depuis la dernière action (clavier, souris) sur tout l'ordinateur.
/// L'original lit la même valeur (`powerMonitor.getSystemIdleTime`, core.asar).
#[cfg(target_os = "macos")]
pub fn system_idle_secs() -> f64 {
    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGEventSourceSecondsSinceLastEventType(state: i32, event_type: u32) -> f64;
    }
    // kCGEventSourceStateCombinedSessionState = 0, kCGAnyInputEventType = ~0.
    let s = unsafe { CGEventSourceSecondsSinceLastEventType(0, u32::MAX) };
    if s.is_finite() && s >= 0.0 {
        s
    } else {
        0.0
    }
}

#[cfg(not(target_os = "macos"))]
pub fn system_idle_secs() -> f64 {
    0.0
}

/// Extensions de fichiers qui peuvent lancer du code quand on les ouvre.
const DANGEROUS: [&str; 34] = [
    "app", "command", "tool", "sh", "zsh", "bash", "csh", "ksh", "fish", "pkg", "mpkg", "dmg", "iso", "exe", "msi",
    "bat", "cmd", "com", "scr", "ps1", "vbs", "js", "jse", "jar", "py", "pl", "rb", "scpt", "applescript",
    "workflow", "terminal", "dylib", "so", "url",
];

/// Vrai si le fichier pourrait lancer un programme quand on l'ouvre.
pub fn is_dangerous(name: &str) -> bool {
    let lower = name.to_lowercase();
    // Double extension trompeuse (« photo.jpg.app ») ou extension dangereuse.
    Path::new(&lower)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| DANGEROUS.contains(&e))
        .unwrap_or(false)
}

/// Marque un fichier enregistré comme « venu d'Internet » : macOS le vérifiera
/// (Gatekeeper) et demandera confirmation avant de l'ouvrir s'il s'agit d'un programme.
#[cfg(target_os = "macos")]
pub fn quarantine(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(p) = CString::new(path.as_os_str().as_bytes()) else { return false };
    let name = CString::new("com.apple.quarantine").unwrap();
    let value = format!("0081;{:x};Voile;", chrono::Utc::now().timestamp());
    let r = unsafe {
        libc::setxattr(p.as_ptr(), name.as_ptr(), value.as_ptr() as *const libc::c_void, value.len(), 0, 0)
    };
    r == 0
}

#[cfg(not(target_os = "macos"))]
pub fn quarantine(_path: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dangerous_names() {
        assert!(is_dangerous("facture.pdf.app"));
        assert!(is_dangerous("Installer.PKG"));
        assert!(is_dangerous("script.command"));
        assert!(!is_dangerous("photo.jpg"));
        assert!(!is_dangerous("notes.txt"));
        assert!(!is_dangerous("sans-extension"));
    }

    #[test]
    fn quarantine_sets_attribute() {
        let dir = std::env::temp_dir().join(format!("voile-q-{}", crate::crypto::random_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("essai.sh");
        std::fs::write(&f, b"echo bonjour").unwrap();
        #[cfg(target_os = "macos")]
        {
            assert!(quarantine(&f));
            let out = std::process::Command::new("xattr").arg("-p").arg("com.apple.quarantine").arg(&f).output().unwrap();
            assert!(String::from_utf8_lossy(&out.stdout).contains("Voile"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn idle_is_sane() {
        assert!(system_idle_secs() >= 0.0);
    }
}
