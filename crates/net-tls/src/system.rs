#[cfg(windows)]
pub fn roots() -> Vec<Vec<u8>> {
    let refused = store("Disallowed");
    store("ROOT").into_iter().filter(|certificate| !refused.contains(certificate)).collect()
}

#[cfg(windows)]
fn store(name: &str) -> Vec<Vec<u8>> {
    use std::ffi::{CStr, c_char, c_void};

    #[repr(C)]
    struct Context {
        encoding: u32,
        bytes: *const u8,
        len: u32,
        info: *const c_void,
        store: *const c_void,
    }
    #[repr(C)]
    struct Usage {
        count: u32,
        ids: *const *const c_char,
    }
    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CertOpenSystemStoreW(provider: usize, name: *const u16) -> *mut c_void;
        fn CertEnumCertificatesInStore(store: *mut c_void, previous: *const Context) -> *const Context;
        fn CertGetEnhancedKeyUsage(context: *const Context, flags: u32, usage: *mut c_void, len: *mut u32) -> i32;
        fn CertCloseStore(store: *mut c_void, flags: u32) -> i32;
    }
    const NOT_FOUND: i32 = 0x8009_2004_u32 as i32;
    const SERVER_AUTH: &[u8] = b"1.3.6.1.5.5.7.3.1";

    let serves_tls = |context: *const Context| unsafe {
        let mut len = 0u32;
        if CertGetEnhancedKeyUsage(context, 0, std::ptr::null_mut(), &mut len) == 0 || len == 0 {
            return false;
        }
        let mut buffer = vec![0u64; (len as usize).div_ceil(8)];
        if CertGetEnhancedKeyUsage(context, 0, buffer.as_mut_ptr().cast(), &mut len) == 0 {
            return false;
        }
        let none_listed = std::io::Error::last_os_error().raw_os_error() == Some(NOT_FOUND);
        let usage = &*buffer.as_ptr().cast::<Usage>();
        if usage.count == 0 {
            return none_listed;
        }
        std::slice::from_raw_parts(usage.ids, usage.count as usize)
            .iter()
            .any(|&id| CStr::from_ptr(id).to_bytes() == SERVER_AUTH)
    };

    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut found = Vec::new();
    unsafe {
        let store = CertOpenSystemStoreW(0, wide.as_ptr());
        if store.is_null() {
            return found;
        }
        let mut context = CertEnumCertificatesInStore(store, std::ptr::null());
        while !context.is_null() {
            if name != "ROOT" || serves_tls(context) {
                found.push(std::slice::from_raw_parts((*context).bytes, (*context).len as usize).to_vec());
            }
            context = CertEnumCertificatesInStore(store, context);
        }
        CertCloseStore(store, 0);
    }
    found
}

#[cfg(not(windows))]
pub fn roots() -> Vec<Vec<u8>> {
    use crate::tls13::x509::pem_certificates;
    let files = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/usr/local/share/certs/ca-root-nss.crt",
    ];
    let named = std::env::var_os("SSL_CERT_FILE").map(std::path::PathBuf::from);
    let file = named.into_iter().chain(files.iter().map(std::path::PathBuf::from)).find_map(|p| std::fs::read(p).ok());
    if let Some(pem) = file {
        return pem_certificates(&pem);
    }
    let Ok(folder) = std::fs::read_dir("/system/etc/security/cacerts") else { return Vec::new() };
    folder.flatten().filter_map(|f| std::fs::read(f.path()).ok()).flat_map(|pem| pem_certificates(&pem)).collect()
}
