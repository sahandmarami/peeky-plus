// Runs a PowerShell snippet behind an Administrator prompt (UAC). A small result file written by the script
// tells us whether it worked; a watcher thread looks for it, so the page hears the outcome even when the
// UAC dialog sits unanswered for a while.
use std::path::PathBuf;
use std::time::Duration;

use windows::core::{HSTRING, PCWSTR, w};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

use crate::sys;

fn result_file(tag: &str) -> PathBuf {
    let clean: String = tag.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    sys::data_dir().join(format!("elevated-{clean}.txt"))
}

/// Runs `script` (PowerShell) elevated. The script must end with writing "ok" or "fail" to the literal
/// RESULT-FILE, which is replaced with the real path here. `on_result` gets "ok", "fail", "cancelled"
/// (UAC declined) or "timeout".
pub fn run(script: &str, tag: &str, on_result: impl Fn(&str) + Send + 'static) {
    let res = result_file(tag);
    let _ = std::fs::remove_file(&res);
    let script = script.replace("RESULT-FILE", &res.to_string_lossy().replace('\\', "/"));
    let bytes: Vec<u8> = script.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    let enc = sys::b64(&bytes);
    let params = format!("-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand {enc}");
    let p = HSTRING::from(params);
    let launched = unsafe {
        let r = ShellExecuteW(None, w!("runas"), w!("powershell.exe"), PCWSTR(p.as_ptr()), PCWSTR::null(), SW_HIDE);
        (r.0 as usize) > 32
    };
    if !launched {
        // the UAC prompt was dismissed (or no shell could start it): report at once
        on_result("cancelled");
        return;
    }
    let tag = tag.to_string();
    std::thread::spawn(move || {
        for _ in 0..720 {
            // up to 6 minutes: the prompt may sit unanswered for a long while (the user reads the
            // screen first), the work itself takes seconds. A short watch would report a timeout
            // while the approved run was still on its way.
            if let Ok(t) = std::fs::read_to_string(&res) {
                let _ = std::fs::remove_file(&res);
                let status = if t.trim() == "ok" { "ok" } else { "fail" };
                on_result(status);
                return;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        on_result("timeout");
    });
    let _ = tag; // kept for log clarity
}
