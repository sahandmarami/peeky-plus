// The Windows Update switch. One toggle that turns the update machinery off for good, and turns it back
// on into factory values. Both directions need an Administrator prompt, which elevate.rs brings up.
//
// What "blocked" means here, in detail:
//   HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU  NoAutoUpdate = 1, AUOptions = 1
//     (the same keys the group policy editor would write; Windows Update reads them before anything else)
//     plus SetDisableUXWUAccess and DisableOSUpgrade one level up, so the update UI itself backs off
//   HKLM\SYSTEM\CurrentControlSet\Services\{wuauserv,UsoSvc,WaaSMedicSvc,DoSvc,BITS,InstallService}
//     Start = 4 (disabled) and the startable ones are stopped on the spot. wuauserv is the update engine,
//     UsoSvc the update orchestrator, WaaSMedic the service that would try to undo the disabling,
//     DoSvc delivery optimization, BITS the download transport, InstallService app updates.
//   the update scheduled tasks (\Microsoft\Windows\WindowsUpdate\*) are disabled, so nothing wakes the
//     engine behind the service's back
//   the updates already queued are dropped: the RebootRequired key and everything in
//     SoftwareDistribution\Download — that is what keeps "Update and shut down" alive on its own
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
$ErrorActionPreference = 'Continue'
try {
  $p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
  New-Item -Path $p -Force | Out-Null
  Set-ItemProperty -Path $p -Name NoAutoUpdate -Value 1 -Type DWord
  Set-ItemProperty -Path $p -Name AUOptions -Value 1 -Type DWord
  Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name SetDisableUXWUAccess -Value 1 -Type DWord -ErrorAction SilentlyContinue
  Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name DisableOSUpgrade -Value 1 -Type DWord -ErrorAction SilentlyContinue
  foreach ($s in 'wuauserv','UsoSvc','WaaSMedicSvc','DoSvc','BITS','InstallService') {
    Set-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $s) -Name Start -Value 4 -Type DWord -ErrorAction SilentlyContinue
  }
  foreach ($s in 'wuauserv','UsoSvc','DoSvc','BITS','InstallService') { try { Stop-Service -Name $s -Force -ErrorAction SilentlyContinue } catch {} }
  foreach ($t in '\Microsoft\Windows\WindowsUpdate\Scheduled Start','\Microsoft\Windows\WindowsUpdate\sih','\Microsoft\Windows\WindowsUpdate\sihboot','\Microsoft\Windows\WindowsUpdate\Automatic App Update') {
    try { schtasks /Change /TN $t /DISABLE | Out-Null } catch {}
  }
  # the updates already staged keep "Update and shut down" alive on their own: drop them too
  Remove-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Uso_RebootRequired' -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item 'C:\Windows\SoftwareDistribution\Download\*' -Recurse -Force -ErrorAction SilentlyContinue
  Set-Content -Path 'RESULT-FILE' -Value 'ok' -Encoding Ascii
} catch {
  Set-Content -Path 'RESULT-FILE' -Value 'fail' -Encoding Ascii
}
"#;

// Factory values: wuauserv, WaaSMedic, DoSvc, BITS and InstallService on demand (Windows starts them when
// it needs them, via triggers), UsoSvc automatic, the update tasks re-enabled, the policy values removed,
// not zeroed, exactly as if the group policy had never been touched.
const UNBLOCK_SCRIPT: &str = r#"
$ErrorActionPreference = 'Continue'
try {
  $p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
  foreach ($n in 'NoAutoUpdate','AUOptions') { Remove-ItemProperty -Path $p -Name $n -ErrorAction SilentlyContinue }
  foreach ($n in 'SetDisableUXWUAccess','DisableOSUpgrade') { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name $n -ErrorAction SilentlyContinue }
  foreach ($s in 'wuauserv','WaaSMedicSvc','DoSvc','BITS','InstallService') {
    Set-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $s) -Name Start -Value 3 -Type DWord -ErrorAction SilentlyContinue
  }
  Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\UsoSvc' -Name Start -Value 2 -Type DWord -ErrorAction SilentlyContinue
  foreach ($t in '\Microsoft\Windows\WindowsUpdate\Scheduled Start','\Microsoft\Windows\WindowsUpdate\sih','\Microsoft\Windows\WindowsUpdate\sihboot','\Microsoft\Windows\WindowsUpdate\Automatic App Update') {
    try { schtasks /Change /TN $t /ENABLE | Out-Null } catch {}
  }
  Set-Content -Path 'RESULT-FILE' -Value 'ok' -Encoding Ascii
} catch {
  Set-Content -Path 'RESULT-FILE' -Value 'fail' -Encoding Ascii
}
"#;
