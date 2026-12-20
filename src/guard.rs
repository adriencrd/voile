//! Protections locales : inactivité de l'ordinateur, fichiers dangereux, marquage des fichiers reçus.

use std::path::Path;

/// Secondes écoulées depuis la dernière action (clavier, souris) sur tout l'ordinateur.
/// L'original lit la même valeur (`powerMonitor.getSystemIdleTime`, core.asar).
/// `None` si le système ne la donne pas (Linux) : on compte alors l'inactivité dans Voile.
#[cfg(target_os = "macos")]
pub fn system_idle_secs() -> Option<f64> {
    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGEventSourceSecondsSinceLastEventType(state: i32, event_type: u32) -> f64;
    }
    // kCGEventSourceStateCombinedSessionState = 0, kCGAnyInputEventType = ~0.
    let s = unsafe { CGEventSourceSecondsSinceLastEventType(0, u32::MAX) };
    (s.is_finite() && s >= 0.0).then_some(s)
}

#[cfg(windows)]
pub fn system_idle_secs() -> Option<f64> {
    #[repr(C)]
    struct LastInputInfo {
        size: u32,
        time: u32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetLastInputInfo(info: *mut LastInputInfo) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetTickCount() -> u32;
    }
    let mut info = LastInputInfo { size: std::mem::size_of::<LastInputInfo>() as u32, time: 0 };
    // Compteurs 32 bits en millisecondes : la soustraction gère leur retour à zéro.
    unsafe { (GetLastInputInfo(&mut info) != 0).then(|| GetTickCount().wrapping_sub(info.time) as f64 / 1000.0) }
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn system_idle_secs() -> Option<f64> {
    None
}

/// Le système sait-il cacher une fenêtre aux captures d'écran ? (Linux : non.)
pub const CAN_HIDE_WINDOW: bool = cfg!(any(target_os = "macos", windows));

/// Ce que devient un fichier reçu quand on l'enregistre.
pub const SAVE_HINT: &str = if cfg!(target_os = "macos") {
    "Le fichier sera marqué « venu d'Internet » : macOS le vérifiera avant de l'ouvrir."
} else if cfg!(windows) {
    "Le fichier sera marqué « venu d'Internet » : Windows vous avertira avant d'ouvrir un programme."
} else {
    "Le fichier sera enregistré sans droit d'exécution."
};

/// Extensions de fichiers qui peuvent lancer du code quand on les ouvre.
const DANGEROUS: &[&str] = &[
    "app", "command", "tool", "sh", "zsh", "bash", "csh", "ksh", "fish", "pkg", "mpkg", "dmg", "iso", "exe", "msi",
    "bat", "cmd", "com", "scr", "ps1", "vbs", "js", "jse", "jar", "py", "pl", "rb", "scpt", "applescript",
    "workflow", "terminal", "dylib", "so", "url",
    // Windows
    "dll", "lnk", "pif", "hta", "cpl", "reg", "vbe", "wsf", "wsh", "msp", "msix", "appx", "appinstaller", "scf", "psm1", "chm",
    // Linux
    "desktop", "appimage", "deb", "rpm", "run", "bin", "flatpakref", "snap",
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

/// Windows : même marque que les navigateurs (zone 3 = Internet), lue par SmartScreen.
#[cfg(windows)]
pub fn quarantine(path: &Path) -> bool {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    std::fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\n").is_ok()
}

/// Linux n'a pas d'équivalent : le fichier est simplement créé sans droit d'exécution.
#[cfg(not(any(target_os = "macos", windows)))]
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
        assert!(is_dangerous("photo.jpg.lnk"));
        assert!(is_dangerous("jeu.AppImage"));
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
        #[cfg(windows)]
        {
            assert!(quarantine(&f));
            let mut mark = f.as_os_str().to_owned();
            mark.push(":Zone.Identifier");
            assert!(std::fs::read_to_string(mark).unwrap().contains("ZoneId=3"));
            assert_eq!(std::fs::read(&f).unwrap(), b"echo bonjour");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn idle_is_sane() {
        assert_eq!(system_idle_secs().is_some(), cfg!(any(target_os = "macos", windows)));
        assert!(system_idle_secs().unwrap_or(0.0) >= 0.0);
    }
}
