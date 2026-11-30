// Slow facts about the machine that the pill mentions when they change: is the internet reachable, is a VPN
// or a system proxy on, and is some program using the microphone or the camera right now.
//
// This file is deliberately FFI-free: 2.5.0-2.5.2 died seconds after every start, and island.log put each
// death right after "net: adapter walk start" — the hand-projected GetAdaptersAddresses call. Nothing in
// the projection survived review, so the walk is gone for good; VPN detection now rides only on the WinRT
// profile API that has run on every machine since 2.4. A connected tunnel registers its own connection
// profile, and its profile name is what the user (or the VPN tool) named it.
use std::ffi::c_void;
use std::sync::OnceLock;

use serde_json::json;
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Networking::Connectivity::{NetworkConnectivityLevel, NetworkInformation};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::*;

use crate::{settings, sys};

// ---------------------------------------------------------------- internet / VPN / proxy
const VPN_WORDS: [&str; 26] = [
    "wireguard", "wintun", "openvpn", "tap-", "vpn", "warp", "sing-box", "singbox", "tun2", "v2ray", "xray", "clash", "mihomo", "nekoray", "nekobox",
    "hiddify", "tailscale", "zerotier", "proton", "nord", "outline", "forti", "anyconnect", "softether", "psiphon", "sstp",
];

fn online() -> bool {
    NetworkInformation::GetInternetConnectionProfile().and_then(|p| p.GetNetworkConnectivityLevel()).map(|l| l == NetworkConnectivityLevel::InternetAccess).unwrap_or(false)
}
/// The name of the active VPN tunnel ("" when there is none), via the WinRT profile API only.
unsafe fn vpn() -> String {
    // the first scan says so, start and finish: if the machine dies mid-scan the log shows it
    static SCAN: OnceLock<()> = OnceLock::new();
    let first = SCAN.set(()).is_ok();
    if first {
        sys::log("net: vpn scan start");
    }
    let mut hit = String::new();
    if let Ok(profiles) = NetworkInformation::GetConnectionProfiles() {
        for p in profiles {
            let name = p.ProfileName().map(|n| n.to_string()).unwrap_or_default();
            let lower = name.to_lowercase();
            if lower.is_empty() || lower.contains("bluetooth") {
                continue;
            }
            // a leftover profile from a tunnel that is down reports no connectivity
            let level = p.GetNetworkConnectivityLevel().unwrap_or(NetworkConnectivityLevel::None);
            if level == NetworkConnectivityLevel::None {
                continue;
            }
            if VPN_WORDS.iter().any(|w| lower.contains(w)) {
                hit = name;
                break;
            }
        }
    }
    if first {
        sys::log("net: vpn scan done");
    }
    hit
}
unsafe fn proxy() -> bool {
    let mut v = 0u32;
    let mut n = 4u32;
    let r = RegGetValueW(HKEY_CURRENT_USER, &HSTRING::from("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"), &HSTRING::from("ProxyEnable"), RRF_RT_REG_DWORD, None, Some(&mut v as *mut u32 as *mut c_void), Some(&mut n));
    r == ERROR_SUCCESS && v != 0
}

// ---------------------------------------------------------------- microphone / camera in use
// Windows keeps, per program, when it last started and stopped using each device; "stopped = 0" means "still on".
unsafe fn subkeys(key: HKEY) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..400u32 {
        let mut name = [0u16; 512];
        let mut n = name.len() as u32;
        if RegEnumKeyExW(key, i, Some(PWSTR(name.as_mut_ptr())), &mut n, None, None, None, None) != ERROR_SUCCESS {
            break;
        }
        out.push(String::from_utf16_lossy(&name[..n as usize]));
    }
    out
}
unsafe fn open(parent: HKEY, path: &str) -> Option<HKEY> {
    let mut k = HKEY::default();
    let p = HSTRING::from(path);
    (RegOpenKeyExW(parent, PCWSTR(p.as_ptr()), None, KEY_READ, &mut k) == ERROR_SUCCESS).then_some(k)
}
unsafe fn qword(key: HKEY, sub: &str, value: &str) -> Option<u64> {
    let mut v = 0u64;
    let mut n = 8u32;
    let r = RegGetValueW(key, &HSTRING::from(sub), &HSTRING::from(value), RRF_RT_REG_QWORD, None, Some(&mut v as *mut u64 as *mut c_void), Some(&mut n));
    (r == ERROR_SUCCESS).then_some(v)
}
fn pretty(key: &str) -> String {
    if key.contains('#') {
        // a desktop program: its path with # for \
        let file = key.rsplit('#').next().unwrap_or(key);
        return file.trim_end_matches(".exe").trim_end_matches(".EXE").to_string();
    }
    // a Store app: Publisher.Name_hash
    let base = key.split('_').next().unwrap_or(key);
    base.rsplit('.').next().unwrap_or(base).to_string()
}
unsafe fn in_use(device: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(root) = open(HKEY_CURRENT_USER, &format!("Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\{device}")) else { return out };
    let mut scan = |key: HKEY| {
        for name in subkeys(key) {
            if name == "NonPackaged" {
                continue;
            }
            if qword(key, &name, "LastUsedTimeStop") == Some(0) && qword(key, &name, "LastUsedTimeStart").unwrap_or(0) != 0 {
                let p = pretty(&name);
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    };
    scan(root);
    if let Some(np) = open(root, "NonPackaged") {
        scan(np);
        let _ = RegCloseKey(np);
    }
    let _ = RegCloseKey(root);
    out
}

pub struct Watch {
    net: Option<(bool, String, bool)>,
    net_seen: Option<(bool, String, bool)>,
    sensors: Option<(Vec<String>, Vec<String>)>,
}
impl Watch {
    pub fn new() -> Self {
        Self { net: None, net_seen: None, sensors: None }
    }
    /// Called every couple of seconds. A network change is reported once two polls in a row agree.
    pub fn poll_net(&mut self) {
        if !settings::flag("netAlerts") {
            self.net = None;
            self.net_seen = None;
            return;
        }
        let now = unsafe { (online(), vpn(), proxy()) };
        if self.net.as_ref() != Some(&now) && (self.net_seen.as_ref() == Some(&now) || self.net.is_none()) {
            let first = self.net.is_none();
            sys::helper(json!({ "t": "net", "online": now.0, "vpn": now.1, "proxy": now.2, "first": first }));
            self.net = Some(now.clone());
        }
        self.net_seen = Some(now);
    }
    pub fn poll_sensors(&mut self) {
        if !settings::flag("sensorDot") {
            if self.sensors.take().is_some() {
                sys::helper(json!({ "t": "sensors", "mic": [], "cam": [] }));
            }
            return;
        }
        let now = unsafe { (in_use("microphone"), in_use("webcam")) };
        if self.sensors.as_ref() != Some(&now) {
            sys::helper(json!({ "t": "sensors", "mic": now.0, "cam": now.1 }));
            self.sensors = Some(now);
        }
    }
}
