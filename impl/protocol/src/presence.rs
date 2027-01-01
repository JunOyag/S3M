//! Demande à Windows le code, l'empreinte ou le mot de passe de la session
//! (`deploiement.packaging#sauvegarde-phrase`), avant d'afficher un secret.
//!
//! Éteinte tant que [`enable`] n'est pas appelé : seuls les programmes le
//! font, jamais un essai automatique, que la fenêtre bloquerait.

use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

static ENABLED: AtomicBool = AtomicBool::new(false);

/// Réponse à la demande.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Confirmed,
    /// Refusée ou abandonnée, avec la raison.
    Refused(String),
    /// Rien à demander : autre système, compte sans mot de passe, service.
    Unavailable,
}

pub fn enable() {
    ENABLED.store(true, SeqCst);
}

/// Ouvre la fenêtre de Windows et attend la réponse ; `reason` y est affiché.
/// Bloque le fil d'exécution.
pub fn ask(reason: &str) -> Answer {
    static OPEN: AtomicBool = AtomicBool::new(false);
    if !ENABLED.load(SeqCst) {
        return Answer::Unavailable;
    }
    if OPEN.swap(true, SeqCst) {
        return Answer::Refused("une demande de Windows est déjà ouverte".into());
    }
    let r = system(&crate::i18n::tr(reason));
    OPEN.store(false, SeqCst);
    r
}

#[cfg(not(windows))]
fn system(_reason: &str) -> Answer {
    Answer::Unavailable
}

#[cfg(windows)]
use self::win::system;

#[cfg(windows)]
mod win {
    use windows::core::{factory, Result, HSTRING, PCWSTR, PWSTR};
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult as Verdict, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::Win32::Foundation::{CloseHandle, ERROR_ACCOUNT_RESTRICTION, ERROR_CANCELLED, ERROR_LOGON_FAILURE, HANDLE};
    use windows::Win32::Security::Authentication::Identity::{GetUserNameExW, NameSamCompatible};
    use windows::Win32::Security::Credentials::{
        CredUIPromptForWindowsCredentialsW, CredUnPackAuthenticationBufferW, CREDUIWIN_ENUMERATE_CURRENT_USER, CREDUI_INFOW,
        CRED_PACK_PROTECTED_CREDENTIALS,
    };
    use windows::Win32::Security::{
        EqualSid, GetTokenInformation, LogonUserW, TokenUser, LOGON32_LOGON, LOGON32_LOGON_INTERACTIVE, LOGON32_LOGON_NETWORK,
        LOGON32_PROVIDER_DEFAULT, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId, OpenProcessToken};
    use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
    use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
    use zeroize::{Zeroize, Zeroizing};

    use super::Answer;

    /// Mots de passe faux acceptés avant d'abandonner.
    const TRIES: u32 = 3;

    pub fn system(reason: &str) -> Answer {
        // Service : aucun écran où demander.
        let mut session = 0;
        if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) }.is_err() || session == 0 {
            return Answer::Unavailable;
        }
        match hello(reason) {
            Ok(Some(a)) => a,
            // Windows Hello absent ou non réglé : mot de passe de la session.
            _ => password(reason),
        }
    }

    /// Windows Hello : code, empreinte ou visage. `None` : pas utilisable.
    fn hello(reason: &str) -> Result<Option<Answer>> {
        if UserConsentVerifier::CheckAvailabilityAsync()?.join()? != UserConsentVerifierAvailability::Available {
            return Ok(None);
        }
        let verifier = factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
        let ask: windows_future::IAsyncOperation<Verdict> =
            unsafe { verifier.RequestVerificationForWindowAsync(GetForegroundWindow(), &HSTRING::from(reason))? };
        Ok(match ask.join()? {
            Verdict::Verified => Some(Answer::Confirmed),
            Verdict::Canceled => Some(Answer::Refused("demande de Windows annulée".into())),
            Verdict::RetriesExhausted => Some(Answer::Refused("trop d'essais refusés par Windows".into())),
            _ => None,
        })
    }

    /// Mot de passe de la session, par la fenêtre de Windows.
    fn password(reason: &str) -> Answer {
        let Some(user) = user_name() else { return Answer::Unavailable };
        let (domain, name) = split(&user);
        // Compte sans mot de passe : Windows refuse le mot de passe vide par
        // règle, et non parce qu'il est faux.
        match logon(name, domain, "", LOGON32_LOGON_NETWORK) {
            Ok(t) => {
                close(t);
                return Answer::Unavailable;
            }
            Err(e) if e.code() == ERROR_ACCOUNT_RESTRICTION.to_hresult() => return Answer::Unavailable,
            Err(_) => {}
        }
        let (text, title) = (HSTRING::from(reason), HSTRING::from("S3m"));
        let info = CREDUI_INFOW {
            cbSize: size_of::<CREDUI_INFOW>() as u32,
            hwndParent: unsafe { GetForegroundWindow() },
            pszMessageText: PCWSTR(text.as_ptr()),
            pszCaptionText: PCWSTR(title.as_ptr()),
            ..Default::default()
        };
        let mut error = 0;
        for _ in 0..TRIES {
            let (mut package, mut out, mut len) = (0, std::ptr::null_mut(), 0);
            let r = unsafe {
                CredUIPromptForWindowsCredentialsW(Some(&info), error, &mut package, None, 0, &mut out, &mut len, None, CREDUIWIN_ENUMERATE_CURRENT_USER)
            };
            if r == ERROR_CANCELLED.0 {
                return Answer::Refused("demande de Windows annulée".into());
            }
            if r != 0 || out.is_null() {
                return Answer::Unavailable;
            }
            let typed = unpack(out, len);
            unsafe {
                std::slice::from_raw_parts_mut(out.cast::<u8>(), len as usize).zeroize();
                CoTaskMemFree(Some(out));
            }
            if let Some((who, pass)) = typed {
                let (domain, name) = split(&who);
                if let Ok(t) = logon(name, domain, &pass, LOGON32_LOGON_INTERACTIVE) {
                    let same = same_user(t);
                    close(t);
                    if same {
                        return Answer::Confirmed;
                    }
                }
            }
            error = ERROR_LOGON_FAILURE.0;
        }
        Answer::Refused("mot de passe de Windows refusé".into())
    }

    /// `DOMAINE\nom` de la session.
    fn user_name() -> Option<String> {
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        unsafe { GetUserNameExW(NameSamCompatible, Some(PWSTR(buf.as_mut_ptr())), &mut len) }.then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }

    /// Domaine et nom ; une adresse (`nom@domaine`) n'a pas de domaine à part.
    fn split(user: &str) -> (Option<&str>, &str) {
        match user.split_once('\\') {
            Some((d, n)) => (Some(d), n),
            None if user.contains('@') => (None, user),
            None => (Some("."), user),
        }
    }

    fn unpack(buf: *const core::ffi::c_void, len: u32) -> Option<(String, Zeroizing<String>)> {
        let (mut user, mut pass) = ([0u16; 514], Zeroizing::new([0u16; 514]));
        let (mut ul, mut pl) = (user.len() as u32, pass.len() as u32);
        unsafe {
            CredUnPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, buf, len, Some(PWSTR(user.as_mut_ptr())), &mut ul, None, None, Some(PWSTR(pass.as_mut_ptr())), &mut pl)
        }
        .ok()?;
        let text = |b: &[u16]| String::from_utf16_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())]);
        Some((text(&user), Zeroizing::new(text(&pass[..]))))
    }

    fn logon(name: &str, domain: Option<&str>, pass: &str, kind: LOGON32_LOGON) -> Result<HANDLE> {
        let wide = |s: &str| Zeroizing::new(s.encode_utf16().chain([0]).collect::<Vec<u16>>());
        let (n, p, d) = (wide(name), wide(pass), domain.map(wide));
        let mut token = HANDLE::default();
        unsafe {
            LogonUserW(PCWSTR(n.as_ptr()), d.as_ref().map_or(PCWSTR::null(), |d| PCWSTR(d.as_ptr())), PCWSTR(p.as_ptr()), kind, LOGON32_PROVIDER_DEFAULT, &mut token)?;
        }
        Ok(token)
    }

    fn close(t: HANDLE) {
        let _ = unsafe { CloseHandle(t) };
    }

    /// La session ouverte par `token` est-elle celle de ce programme ? Un autre
    /// compte de l'ordinateur ne suffit pas.
    fn same_user(token: HANDLE) -> bool {
        // Aligné pour `TOKEN_USER`, suivi de son identifiant (68 o au plus).
        type Buf = [u64; 32];
        let read = |t: HANDLE| -> Option<Buf> {
            let (mut b, mut n) = (Buf::default(), 0);
            unsafe { GetTokenInformation(t, TokenUser, Some(b.as_mut_ptr().cast()), size_of::<Buf>() as u32, &mut n) }.ok().map(|()| b)
        };
        let mut mine = HANDLE::default();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut mine) }.is_err() {
            return false;
        }
        let (a, b) = (read(token), read(mine));
        close(mine);
        match (a, b) {
            (Some(a), Some(b)) => unsafe {
                let sid = |b: &Buf| (*b.as_ptr().cast::<TOKEN_USER>()).User.Sid;
                EqualSid(sid(&a), sid(&b)).is_ok()
            },
            _ => false,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_session_name_is_read_and_split() {
            let u = user_name().unwrap();
            let (d, n) = split(&u);
            assert!(d.is_some_and(|d| !d.is_empty()) && !n.is_empty());
            assert_eq!(split("nom@exemple.org"), (None, "nom@exemple.org"));
            assert_eq!(split("nom"), (Some("."), "nom"));
        }

        #[test]
        fn this_process_belongs_to_its_own_session() {
            let mut t = HANDLE::default();
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) }.unwrap();
            assert!(same_user(t));
            close(t);
            assert!(!same_user(HANDLE::default()));
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn nothing_is_asked_unless_enabled() {
        assert_eq!(super::ask("essai"), super::Answer::Unavailable);
    }
}
