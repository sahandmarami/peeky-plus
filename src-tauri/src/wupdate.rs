// The Windows Update switch. One toggle that turns the update machinery off for good: the policy key that
// Windows itself honours, plus disabling (and stopping) the Update service and its helpers. Turning it back
// on restores the factory values. Both directions need an Administrator prompt, which elevate.rs brings up.
//
// What "blocked" means here, in detail:
//   HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU  NoAutoUpdate = 1, AUOptions = 1
//     (the same keys the group policy editor would write; Windows Update reads them before anything else)
//   HKLM\SYSTEM\CurrentControlSet\Services\{wuauserv,UsoSvc,WaaSMedicSvc,DoSvc}  Start = 4 (disabled)
//     and the startable ones are stopped on the spot. wuauserv is the update engine, UsoSvc the update
//     orchestrator, WaaSMedic the service that would try to undo the disabling, DoSvc delivery optimization.
// A restart afterwards is still worth it: it closes anything that already had itself loaded.
use std::ffi::c_void;

use serde_json::{json, Value};
use windows::core::HSTRING;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{RegGetValueW, HKEY, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};

use crate::elevate;
use crate::sys;

const POLICY_PATH: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";

fn dword(root: HKEY, path: &str, name: &str) -> Option<u32> {
    let mut v = 0u32;
    let mut n = 4u32;
    let r = unsafe {
        RegGetValueW(root, &HSTRING::from(path), &HSTRING::from(name), RRF_RT_REG_DWORD, None, Some(&mut v as *mut u32 as *mut c_void), Some(&mut n))
    };
    (r == ERROR_SUCCESS).then_some(v)
}

/// The Start value of a service in the registry (4 = disabled, 2 = automatic, 3 = on demand).
fn service_start(name: &str) -> u32 {
    dword(HKEY_LOCAL_MACHINE, &format!(r"SYSTEM\CurrentControlSet\Services\{name}"), "Start").unwrap_or(0)
}

fn policy_on() -> bool {
    dword(HKEY_LOCAL_MACHINE, POLICY_PATH, "NoAutoUpdate").unwrap_or(0) != 0
}

/// What the page's switch shows. "blocked" only reads the machine — no elevation needed for reading.
pub fn status() -> Value {
    let svc = service_start("wuauserv");
    json!({
        "blocked": svc == 4 || (svc == 0 && policy_on()),   // 0: the key could not be read (a cleaner stripped it) — fall back to the policy
        "policy": policy_on(),
        "service": svc,
        "medic": service_start("WaaSMedicSvc"),
    })
}

pub fn set(on: bool) {
    let (script, tag, word) = if on { (BLOCK_SCRIPT, "wupdate-on", "blocked") } else { (UNBLOCK_SCRIPT, "wupdate-off", "unblocked") };
    elevate::run(script, tag, move |status| {
        sys::log(&format!("windows updates {word}: {status}"));
        match status {
            "ok" => sys::helper(json!({ "t": "wupdate", "blocked": on })),        // the page re-reads nothing: this is the new state
            _ => sys::helper(json!({ "t": "wupdate", "blocked": null })),          // declined or failed: the switch goes back
        }
    });
}

const BLOCK_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
try {
  $p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
  New-Item -Path $p -Force | Out-Null
  Set-ItemProperty -Path $p -Name NoAutoUpdate -Value 1 -Type DWord
  Set-ItemProperty -Path $p -Name AUOptions -Value 1 -Type DWord
  foreach ($s in 'wuauserv','UsoSvc','WaaSMedicSvc','DoSvc') {
    Set-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $s) -Name Start -Value 4 -Type DWord
  }
  foreach ($s in 'wuauserv','UsoSvc','DoSvc') { try { Stop-Service -Name $s -Force -ErrorAction SilentlyContinue } catch {} }
  Set-Content -Path 'RESULT-FILE' -Value 'ok' -Encoding Ascii
} catch {
  Set-Content -Path 'RESULT-FILE' -Value 'fail' -Encoding Ascii
}
"#;

// Factory values: wuauserv on demand (Windows starts it when it needs it, via triggers), UsoSvc automatic,
// WaaSMedic on demand, DoSvc on demand. The policy values are removed, not zeroed, exactly as if the
// group policy had never been touched.
const UNBLOCK_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
try {
  $p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
  Remove-ItemProperty -Path $p -Name NoAutoUpdate -ErrorAction SilentlyContinue
  Remove-ItemProperty -Path $p -Name AUOptions -ErrorAction SilentlyContinue
  foreach ($s in 'wuauserv','WaaSMedicSvc','DoSvc') {
    Set-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $s) -Name Start -Value 3 -Type DWord -ErrorAction SilentlyContinue
  }
  Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\UsoSvc' -Name Start -Value 2 -Type DWord -ErrorAction SilentlyContinue
  Set-Content -Path 'RESULT-FILE' -Value 'ok' -Encoding Ascii
} catch {
  Set-Content -Path 'RESULT-FILE' -Value 'fail' -Encoding Ascii
}
"#;
