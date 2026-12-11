//! OS process probes shared by the tray, watchdog and launcher.
#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use crate::session_lifecycle::ProcessProbe;
use crate::state::PamLaunchEntry;

/// Whether `pid` refers to a running process. Unknown (e.g. access denied)
/// counts as alive so a launch is never reaped by mistake.
#[cfg(target_os = "windows")]
pub fn process_alive(pid: u32) -> bool {
    use windows::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, STILL_ACTIVE};
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(handle) => handle,
        // ERROR_INVALID_PARAMETER: no process with that id exists.
        Err(err) => return err.code() != ERROR_INVALID_PARAMETER.to_hresult(),
    };
    let mut exit_code = 0u32;
    let alive = match unsafe { GetExitCodeProcess(handle, &mut exit_code) } {
        Ok(()) => exit_code == STILL_ACTIVE.0 as u32,
        Err(_) => true,
    };
    let _ = unsafe { CloseHandle(handle) };
    alive
}

#[cfg(not(target_os = "windows"))]
pub fn process_alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// Full image path of a running process, if it can be queried.
#[cfg(target_os = "windows")]
pub fn process_image_path(pid: u32) -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut buffer = [0u16; 1024];
    let mut len = buffer.len() as u32;
    let result = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut len,
        )
    };
    let _ = unsafe { CloseHandle(handle) };
    result.ok()?;
    Some(String::from_utf16_lossy(&buffer[..len as usize]))
}

#[cfg(not(target_os = "windows"))]
pub fn process_image_path(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
}

/// Liveness of a recorded PAM launch; entries without a PID count as running.
pub fn probe_launch(entry: &PamLaunchEntry) -> ProcessProbe {
    match entry.process_id {
        Some(pid) if !process_alive(pid) => ProcessProbe::Exited,
        _ => ProcessProbe::Running,
    }
}
