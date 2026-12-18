//! MSI product lookup for the installed eGuard agent package.

/// Return the ProductCode of the first installed product that shares
/// `upgrade_code` (braced GUID), via `MsiEnumRelatedProductsW`.
/// `None` when no related product is installed. Callers validate the shape.
pub fn find_related_product_code(upgrade_code: &str) -> Option<String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::ApplicationInstallationAndServicing::MsiEnumRelatedProductsW;

    let upgrade: Vec<u16> = upgrade_code.encode_utf16().chain(Some(0)).collect();
    // A product code GUID is 38 chars + NUL.
    let mut buf = [0u16; 39];
    // SAFETY: `upgrade` is NUL-terminated and outlives the call; `buf` holds
    // the 39 WCHARs the API requires for a GUID plus terminator.
    let rc =
        unsafe { MsiEnumRelatedProductsW(PCWSTR(upgrade.as_ptr()), 0, 0, PWSTR(buf.as_mut_ptr())) };
    if rc != ERROR_SUCCESS.0 {
        return None;
    }
    let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}
