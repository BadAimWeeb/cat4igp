use super::{certificate_pin, invalid};
use crate::config::OpenvpnConfig;
use cat4igp_shared::control::OpenvpnFingerprint;
use chrono::{Datelike, Days, Months, Utc};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const DIRECTORY: &str = "openvpn-identity";
const CERTIFICATE: &str = "certificate.pem";
const PRIVATE_KEY: &str = "private-key.pem";

pub(crate) struct Material<'a> {
    pub certificate: std::borrow::Cow<'a, Path>,
    pub private_key: std::borrow::Cow<'a, Path>,
    pub pin: OpenvpnFingerprint,
}

fn check_directory(path: &Path, private: bool) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.uid() != unsafe { libc::geteuid() }
        || (metadata.mode() & if private { 0o077 } else { 0o022 }) != 0 {
        return Err(invalid(format!("unsafe OpenVPN identity directory: {}", path.display())));
    }
    Ok(())
}

fn managed_paths(dir: &Path) -> io::Result<(PathBuf, PathBuf)> {
    check_directory(dir, true)?;
    let paths = (dir.join(CERTIFICATE), dir.join(PRIVATE_KEY));
    for path in [&paths.0, &paths.1] {
        let metadata = fs::symlink_metadata(path).map_err(|error| {
            io::Error::new(error.kind(), format!("cannot read saved OpenVPN identity at {}: {error}; restore the original certificate and key", path.display()))
        })?;
        if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o7777 != 0o600 || metadata.nlink() != 1 {
            return Err(invalid(format!("unsafe saved OpenVPN identity file: {}", path.display())));
        }
    }
    Ok(paths)
}

pub(crate) fn load<'a>(config: &'a OpenvpnConfig, data_dir: &Path) -> io::Result<Material<'a>> {
    let (certificate, private_key) = match (&config.certificate, &config.private_key) {
        (Some(cert), Some(key)) => (cert.as_path().into(), key.as_path().into()),
        (None, None) => {
            let dir = std::path::absolute(data_dir)?;
            check_directory(&dir, false)?;
            let (cert, key) = managed_paths(&dir.join(DIRECTORY))?;
            (std::borrow::Cow::Owned(cert), std::borrow::Cow::Owned(key))
        }
        _ => return Err(invalid("openvpn certificate and private_key must both be set or both be omitted")),
    };
    let pin = certificate_pin(&certificate, &private_key, config.certificate.is_none())?;
    Ok(Material { certificate, private_key, pin })
}

pub(crate) fn provision<'a>(config: &'a OpenvpnConfig, data_dir: &Path) -> io::Result<Material<'a>> {
    if config.certificate.is_none() && config.private_key.is_none() { ensure(data_dir)?; }
    load(config, data_dir)
}

fn write_private(path: &Path, contents: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()
}

/// Publish the whole identity at once without replacing an existing directory,
/// including if another daemon or the fingerprint command gets there first.
fn publish(from: &Path, to: &Path) -> io::Result<()> {
    let from = CString::new(from.as_os_str().as_encoded_bytes())?;
    let to = CString::new(to.as_os_str().as_encoded_bytes())?;
    // Use the syscall because the libc wrapper is not available on musl targets.
    if unsafe { libc::syscall(libc::SYS_renameat2, libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), libc::RENAME_NOREPLACE) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn ensure(data_dir: &Path) -> io::Result<()> {
    let data_dir = std::path::absolute(data_dir)?;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&data_dir)?;
    check_directory(&data_dir, false)?;
    let dir = data_dir.join(DIRECTORY);
    match fs::symlink_metadata(&dir) {
        Ok(_) => return managed_paths(&dir).map(drop),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {},
        Err(error) => return Err(error),
    }

    let today = Utc::now().date_naive();
    let date = |d: chrono::NaiveDate| rcgen::date_time_ymd(d.year(), d.month() as u8, d.day() as u8);
    let mut params = rcgen::CertificateParams::new(Vec::new()).map_err(io::Error::other)?;
    params.distinguished_name.push(rcgen::DnType::CommonName, "cat4igp OpenVPN");
    params.not_before = date(today - Days::new(1));
    params.not_after = date(today + Months::new(120));
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth, rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let key = rcgen::KeyPair::generate().map_err(io::Error::other)?;
    let certificate = params.self_signed(&key).map_err(io::Error::other)?;

    let stage = tempfile::Builder::new().prefix(".openvpn-identity-")
        .permissions(fs::Permissions::from_mode(0o700)).tempdir_in(&data_dir)?;
    write_private(&stage.path().join(CERTIFICATE), &certificate.pem())?;
    write_private(&stage.path().join(PRIVATE_KEY), &key.serialize_pem())?;
    File::open(stage.path())?.sync_all()?;
    match publish(stage.path(), &dir) {
        Ok(()) => { let _ = stage.keep(); }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => { managed_paths(&dir)?; }
        Err(error) => return Err(error),
    }
    File::open(&data_dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn automatic() -> OpenvpnConfig { OpenvpnConfig { enabled: true, certificate: None, private_key: None } }

    #[test]
    fn generated_identity_is_private_stable_and_unique() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        ensure(first.path()).unwrap();
        let material = load(&automatic(), first.path()).unwrap().pin;
        let private_key = fs::read(first.path().join(DIRECTORY).join(PRIVATE_KEY)).unwrap();
        ensure(first.path()).unwrap();
        assert_eq!(load(&automatic(), first.path()).unwrap().pin, material);
        assert_eq!(fs::read(first.path().join(DIRECTORY).join(PRIVATE_KEY)).unwrap(), private_key);
        ensure(second.path()).unwrap();
        assert_ne!(load(&automatic(), second.path()).unwrap().pin, material);
    }

    #[test]
    fn mismatched_saved_key_is_rejected_without_regeneration() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        ensure(first.path()).unwrap();
        ensure(second.path()).unwrap();
        let original = fs::read(first.path().join(DIRECTORY).join(CERTIFICATE)).unwrap();
        let key = first.path().join(DIRECTORY).join(PRIVATE_KEY);
        let mismatched = fs::read(second.path().join(DIRECTORY).join(PRIVATE_KEY)).unwrap();
        fs::write(&key, &mismatched).unwrap();
        assert!(provision(&automatic(), first.path()).is_err());
        assert_eq!(fs::read(key).unwrap(), mismatched);
        assert_eq!(fs::read(first.path().join(DIRECTORY).join(CERTIFICATE)).unwrap(), original);
    }

    #[test]
    fn concurrent_generation_publishes_one_identity() {
        let dir = tempfile::tempdir().unwrap();
        let start = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            let tasks: Vec<_> = (0..4).map(|_| scope.spawn(|| {
                start.wait();
                ensure(dir.path()).unwrap();
                load(&automatic(), dir.path()).unwrap().pin
            })).collect();
            let pins: Vec<_> = tasks.into_iter().map(|task| task.join().unwrap()).collect();
            assert!(pins.iter().all(|&pin| pin == pins[0]));
        });
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn incomplete_or_symlinked_identity_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        ensure(dir.path()).unwrap();
        let identity = dir.path().join(DIRECTORY);
        let cert = fs::read(identity.join(CERTIFICATE)).unwrap();
        fs::remove_file(identity.join(PRIVATE_KEY)).unwrap();
        assert!(ensure(dir.path()).is_err());
        assert_eq!(fs::read(identity.join(CERTIFICATE)).unwrap(), cert);
        assert!(!identity.join(PRIVATE_KEY).exists());
        symlink(identity.join(CERTIFICATE), identity.join(PRIVATE_KEY)).unwrap();
        assert!(ensure(dir.path()).is_err());
        assert!(fs::symlink_metadata(identity.join(PRIVATE_KEY)).unwrap().is_symlink());
    }
}
