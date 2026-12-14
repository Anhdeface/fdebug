//! Authenticode signer verification -- an anchor that is not on the attacker's disk.
//!
//! Every other integrity reference in this crate is derived from the launched
//! artifact, so an attacker who patches the file before launch satisfies all of
//! them at once (see the cross-view proof in the verification suite). A signer
//! identity is different in kind: the *private* key never ships in the binary,
//! so a patched rebuild cannot be made to look like the original.
//!
//! # Policy
//!
//! Enforcement is opt-in by configured thumbprint ([`SignaturePolicy::require_signer`]).
//! A project that has not configured a signer keeps working; a project that has
//! cannot be patched by an unsigned rebuild. The verdict is an enum rather than
//! a bool because "unsigned" and "signed by someone else" call for different
//! responses from the caller.
//!
//! # What this does and does not prove
//!
//! It proves *who signed the file*. It does not prove the file is the one the
//! developer intended: a valid signer can still ship a patched build. That is
//! why this is combined with the build-time digest in `build_identity`.

use std::path::Path;

/// SHA-1 thumbprint of the signer certificate, as configured by the developer.
///
/// SHA-1 is used because that is what Authenticode thumbprints are; it is an
/// identifier here, not a security primitive -- the signature itself is
/// verified by the OS.
pub type Thumbprint = [u8; 20];
/// What the caller requires of the running image's signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignaturePolicy {
    /// The only acceptable signer thumbprint.
    pub required_signer: Thumbprint,
}

impl SignaturePolicy {
    /// Requires the image to be signed by the given thumbprint.
    pub const fn require_signer(thumbprint: Thumbprint) -> Self {
        Self {
            required_signer: thumbprint,
        }
    }
}

/// Outcome of inspecting the running image's signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureVerdict {
    /// The image carries no Authenticode signature.
    Unsigned,
    /// The image is signed and the signature verifies, by this thumbprint.
    SignedBy(Thumbprint),
    /// The image is signed and verifies, but by a different identity.
    SignedByOther {
        /// Thumbprint of the actual signer.
        actual: Thumbprint,
    },
    /// The signature is present but does not verify (tampered file, bad digest,
    /// untrusted chain, ...).
    Invalid,
    /// The signature could not be inspected at all.
    Unavailable,
}

impl SignatureVerdict {
    /// Whether this verdict satisfies `policy`.
    ///
    /// `None` means no signer was configured, so only a *broken* signature is
    /// rejected: an unsigned binary stays usable for development and testing.
    pub fn is_trusted(self, policy: Option<&SignaturePolicy>) -> bool {
        match (self, policy) {
            // A present-but-broken signature is always a red flag.
            (SignatureVerdict::Invalid, _) => false,
            (_, None) => true,
            (SignatureVerdict::SignedBy(tp), Some(p)) => tp == p.required_signer,
            _ => false,
        }
    }

    /// Convenience: trusted under no policy beyond "signature must not be broken".
    pub fn is_trusted_default(self) -> bool {
        self.is_trusted(None)
    }
}

#[cfg(target_os = "windows")]
mod imp {
    use super::*;

    use windows::core::GUID;
    use windows::Win32::Foundation::{HANDLE, HWND};
    use windows::Win32::Security::Cryptography::CERT_SHA1_HASH_PROP_ID;
    use windows::Win32::Security::WinTrust::{
        WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
        WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2,
        WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
        WTD_SAFER_FLAG, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    /// Reads the leaf signer's SHA-1 thumbprint from the provider state that
    /// `WinVerifyTrust` populated.
    unsafe fn signer_thumbprint(state: HANDLE) -> Option<Thumbprint> {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
        if signer.is_null() {
            return None;
        }
        let cert = WTHelperGetProvCertFromChain(signer, 0);
        if cert.is_null() || (*cert).pCert.is_null() {
            return None;
        }
        let mut hash = [0u8; 20];
        let mut len = 20u32;
        windows::Win32::Security::Cryptography::CertGetCertificateContextProperty(
            (*cert).pCert,
            CERT_SHA1_HASH_PROP_ID,
            Some(hash.as_mut_ptr() as *mut core::ffi::c_void),
            &mut len,
        )
        .ok()?;
        Some(hash)
    }

    pub fn inspect(path: &Path) -> SignatureVerdict {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: windows::core::PCWSTR(wide.as_ptr()),
            hFile: HANDLE::default(),
            pgKnownSubject: std::ptr::null_mut(),
        };

        let mut trust_data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            pPolicyCallbackData: std::ptr::null_mut(),
            pSIPClientData: std::ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            // VERIFY (not IGNORE) so the provider state is available afterwards.
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: HANDLE::default(),
            pwszURLReference: windows::core::PWSTR::null(),
            dwProvFlags: WTD_SAFER_FLAG,
            dwUIContext: Default::default(),
            pSignatureSettings: std::ptr::null_mut(),
        };

        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = unsafe {
            WinVerifyTrust(
                HWND::default(),
                &mut action,
                &mut trust_data as *mut _ as *mut core::ffi::c_void,
            )
        };

        let verdict = if status != 0 {
            let hresult = windows::core::HRESULT(status);
            if hresult == windows::Win32::Foundation::TRUST_E_NOSIGNATURE
                || hresult == windows::Win32::Foundation::TRUST_E_SUBJECT_FORM_UNKNOWN
                || hresult == windows::Win32::Foundation::TRUST_E_PROVIDER_UNKNOWN
            {
                SignatureVerdict::Unsigned
            } else {
                SignatureVerdict::Invalid
            }
        } else {
            match unsafe { signer_thumbprint(trust_data.hWVTStateData) } {
                Some(tp) => SignatureVerdict::SignedBy(tp),
                None => SignatureVerdict::Unavailable,
            }
        };

        // Always release the provider state.
        trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe {
            let _ = WinVerifyTrust(
                HWND::default(),
                &mut action,
                &mut trust_data as *mut _ as *mut core::ffi::c_void,
            );
        }

        verdict
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use super::*;

    pub fn inspect(_path: &Path) -> SignatureVerdict {
        SignatureVerdict::Unavailable
    }
}

/// Inspects the Authenticode signature of the running executable.
///
/// `policy` is `None` when the developer has not configured a signer; the
/// verdict is still returned so the caller can log or gate on it.
pub fn inspect_current_image(policy: Option<&SignaturePolicy>) -> SignatureVerdict {
    let path = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return SignatureVerdict::Unavailable,
    };
    let verdict = imp::inspect(&path);

    // With a policy configured, normalise "signed by other" so callers do not
    // have to match on the thumbprint themselves.
    match (verdict, policy) {
        (SignatureVerdict::SignedBy(tp), Some(p)) if tp != p.required_signer => {
            SignatureVerdict::SignedByOther { actual: tp }
        }
        (v, _) => v,
    }
}

/// Whether the running image satisfies `policy`.
pub fn current_image_is_trusted(policy: Option<&SignaturePolicy>) -> bool {
    inspect_current_image(policy).is_trusted(policy)
}
