use async_zip::base::read::seek::ZipFileReader;
use chrono::Local;
use futures::AsyncReadExt as _;
use plist_macro::plist;
use std::{future::Future, io::Cursor, path::Path};
use tokio::io::{AsyncBufRead, AsyncReadExt as TokioAsyncReadExt, AsyncSeek, BufReader};

use crate::{
    IdeviceError, IdeviceService,
    afc::{AfcClient, opcode::AfcFopenMode},
    installation_proxy::InstallationProxyError,
    provider::IdeviceProvider,
};

#[cfg(feature = "rsd")]
use crate::{RsdService, provider::RsdProvider, rsd};

pub const PUBLIC_STAGING: &str = "PublicStaging";

pub const IPCC_REMOTE_FILE: &str = "idevice.ipcc";

pub const IPA_REMOTE_FILE: &str = "idevice.ipa";

const AFC_UPLOAD_CHUNK_SIZE: usize = 1024 * 1024; // this is what libimobiledevice uses in afcclient

/// Result of a prepared upload, containing the remote path to use in Install/Upgrade
pub struct InstallPackage {
    /// Path inside the AFC jail for InstallationProxy `PackagePath`
    pub remote_package_path: String,

    // Each package type has a special option that has to be passed
    pub options: plist::Value,
}

/// Represent the type of package being installed.
pub enum PackageType {
    Ipcc, // Carrier bundle package
    // an IPA package needs the build id to be installed
    Ipa(String), // iOS app package
    Unknown,
}

impl PackageType {
    pub fn get_remote_file(&self) -> Result<&'static str, IdeviceError> {
        match self {
            Self::Ipcc => Ok(IPCC_REMOTE_FILE),
            Self::Ipa(_) => Ok(IPA_REMOTE_FILE),
            Self::Unknown => {
                Err(InstallationProxyError::OperationFailed("invalid package".into()).into())
            }
        }
    }
}

/// Ensure `PublicStaging` exists on device via AFC
pub async fn ensure_public_staging(afc: &mut AfcClient) -> Result<(), IdeviceError> {
    // Try to stat and if it fails, create directory
    match afc.get_file_info(PUBLIC_STAGING).await {
        Ok(_) => Ok(()),
        Err(_) => afc.mk_dir(PUBLIC_STAGING).await,
    }
}

// Get the bundle id of a package by looping through it's files and looking inside of the
// `Info.plist`
pub async fn get_bundle_id<T>(file: &mut T) -> Result<String, IdeviceError>
where
    T: AsyncBufRead + AsyncSeek + Unpin,
{
    let mut zip_file = ZipFileReader::with_tokio(file)
        .await
        .map_err(InstallationProxyError::from)?;

    for i in 0..zip_file.file().entries().len() {
        let mut entry_reader = zip_file
            .reader_with_entry(i)
            .await
            .map_err(InstallationProxyError::from)?;
        let entry = entry_reader.entry();

        let inner_file_path = entry
            .filename()
            .as_str()
            .map_err(|_| IdeviceError::Utf8Error)?
            .trim_end_matches('/');

        let path_segments_count = inner_file_path.split('/').count();

        // there's multiple `Info.plist` files, we only need the one that's in the root of the
        // package
        //
        //                           1             2              3
        // which is in this case: Playload -> APP_NAME.app -> Info.plist
        if inner_file_path.ends_with("Info.plist") && path_segments_count == 3 {
            let mut info_plist_bytes = Vec::new();
            entry_reader.read_to_end(&mut info_plist_bytes).await?;

            let info_plist: plist::Value = plist::from_bytes(&info_plist_bytes)?;

            if let Some(bundle_id) = info_plist
                .as_dictionary()
                .and_then(|dict| dict.get("CFBundleIdentifier"))
                .and_then(|v| v.as_string())
            {
                return Ok(bundle_id.to_string());
            }
        }
    }

    Err(IdeviceError::NotFound)
}

/// Determines the type of package based on its content (IPA or IPCC).
pub async fn determine_package_type_from_reader<T>(
    package: &mut T,
) -> Result<PackageType, IdeviceError>
where
    T: AsyncBufRead + AsyncSeek + Unpin,
{
    let mut archive = ZipFileReader::with_tokio(&mut *package)
        .await
        .map_err(InstallationProxyError::from)?;

    // the first index is the first folder name, which is probably `Payload`
    //
    // we need the folder inside of that `Payload`, which has an extension that we can
    // determine the type of the package from it, hence the second index
    let inside_folder = archive
        .reader_with_entry(1)
        .await
        .map_err(InstallationProxyError::from)?;

    let folder_name = inside_folder
        .entry()
        .filename()
        .as_str()
        .map_err(|_| IdeviceError::Utf8Error)?
        .split('/')
        .nth(1)
        // only if the package does not have anything inside of the `Payload` folder
        .ok_or(InstallationProxyError::from(
            async_zip::error::ZipError::EntryIndexOutOfBounds,
        ))?
        .to_string();

    drop(inside_folder);
    drop(archive);

    let bundle_id = get_bundle_id(package).await?;

    if folder_name.ends_with(".bundle") {
        Ok(PackageType::Ipcc)
    } else if folder_name.ends_with(".app") {
        Ok(PackageType::Ipa(bundle_id))
    } else {
        Ok(PackageType::Unknown)
    }
}

/// Determines the type of package based on its in-memory content (IPA or IPCC).
pub async fn determine_package_type<P: AsRef<[u8]>>(
    package: &P,
) -> Result<PackageType, IdeviceError> {
    let mut package_cursor = BufReader::new(Cursor::new(package.as_ref()));
    determine_package_type_from_reader(&mut package_cursor).await
}

/// Upload a single file to a destination path on device using AFC
pub async fn afc_upload_file<F: AsRef<[u8]>>(
    afc: &mut AfcClient,
    file: F,
    remote_path: &str,
) -> Result<(), IdeviceError> {
    let mut fd = afc.open(remote_path, AfcFopenMode::WrOnly).await?;
    fd.write_entire(file.as_ref()).await?;
    fd.close().await
}

/// Upload a local file to a destination path on device using AFC without loading it all into memory.
pub async fn afc_upload_file_from_path(
    afc: &mut AfcClient,
    local_path: impl AsRef<Path>,
    remote_path: &str,
) -> Result<(), IdeviceError> {
    let mut src = tokio::fs::File::open(local_path).await?;
    let mut fd = afc.open(remote_path, AfcFopenMode::WrOnly).await?;
    let mut buffer = vec![0; AFC_UPLOAD_CHUNK_SIZE];

    loop {
        let read = src.read(&mut buffer).await?;
        if read == 0 {
            break;
        }

        fd.write_entire(&buffer[..read]).await?;
    }

    fd.close().await
}

fn progress_updates(
    uploaded_bytes: usize,
    total_bytes: usize,
    last_reported_percent: &mut u64,
) -> std::ops::RangeInclusive<u64> {
    let percent = ((((uploaded_bytes as u128) * 100) / (total_bytes as u128)).min(100u128)) as u64;
    let start = last_reported_percent.saturating_add(1);

    if percent > *last_reported_percent {
        *last_reported_percent = percent;
    }

    start..=percent
}

/// Upload a single file to a destination path on device using AFC and report progress.
///
/// The callback receives `(percent_complete, state)` and is invoked once for each newly reached
/// integer percentage point.
pub async fn afc_upload_file_callback<F: AsRef<[u8]>, Fut, S>(
    afc: &mut AfcClient,
    file: F,
    remote_path: &str,
    callback: impl Fn((u64, S)) -> Fut,
    state: S,
) -> Result<(), IdeviceError>
where
    Fut: Future<Output = ()>,
    S: Clone,
{
    let file = file.as_ref();
    let total_bytes = file.len();
    let mut fd = afc.open(remote_path, AfcFopenMode::WrOnly).await?;

    if total_bytes == 0 {
        callback((100, state)).await;
        return fd.close().await;
    }

    let mut uploaded_bytes = 0usize;
    let mut last_reported_percent = 0u64;

    for chunk in file.chunks(AFC_UPLOAD_CHUNK_SIZE) {
        fd.write_entire(chunk).await?;
        uploaded_bytes += chunk.len();

        for percent in progress_updates(uploaded_bytes, total_bytes, &mut last_reported_percent) {
            callback((percent, state.clone())).await;
        }
    }

    fd.close().await
}

/// Upload a local file to a destination path on device using AFC and report progress.
pub async fn afc_upload_file_from_path_callback<Fut, S>(
    afc: &mut AfcClient,
    local_path: impl AsRef<Path>,
    remote_path: &str,
    callback: impl Fn((u64, S)) -> Fut,
    state: S,
) -> Result<(), IdeviceError>
where
    Fut: Future<Output = ()>,
    S: Clone,
{
    let local_path = local_path.as_ref();
    let total_bytes = tokio::fs::metadata(local_path).await?.len() as usize;
    let mut src = tokio::fs::File::open(local_path).await?;
    let mut fd = afc.open(remote_path, AfcFopenMode::WrOnly).await?;

    if total_bytes == 0 {
        callback((100, state)).await;
        return fd.close().await;
    }

    let mut buffer = vec![0; AFC_UPLOAD_CHUNK_SIZE];
    let mut uploaded_bytes = 0usize;
    let mut last_reported_percent = 0u64;

    loop {
        let read = src.read(&mut buffer).await?;
        if read == 0 {
            break;
        }

        fd.write_entire(&buffer[..read]).await?;
        uploaded_bytes += read;

        for percent in progress_updates(uploaded_bytes, total_bytes, &mut last_reported_percent) {
            callback((percent, state.clone())).await;
        }
    }

    fd.close().await
}

/// Recursively upload a directory to device via AFC (mirror contents)
pub async fn afc_upload_dir(
    afc: &mut AfcClient,
    local_dir: &Path,
    remote_dir: &str,
) -> Result<(), IdeviceError> {
    use std::collections::VecDeque;
    afc.mk_dir(remote_dir).await.ok();

    let mut queue: VecDeque<(std::path::PathBuf, String)> = VecDeque::new();
    queue.push_back((local_dir.to_path_buf(), remote_dir.to_string()));

    // Count total files to upload so we can print progress (iterative to avoid recursive async)
    let total_files = {
        let mut total: u64 = 0;
        let mut dirs: VecDeque<std::path::PathBuf> = VecDeque::new();
        dirs.push_back(local_dir.to_path_buf());

        while let Some(p) = dirs.pop_front() {
            let mut rd = tokio::fs::read_dir(&p).await?;
            while let Some(entry) = rd.next_entry().await? {
                let meta = entry.metadata().await?;
                let path = entry.path();
                if meta.is_dir() {
                    dirs.push_back(path);
                } else if meta.is_file() {
                    total = total.saturating_add(1);
                }
            }
        }

        total
    };
    let mut uploaded_files: u64 = 0;
    let mut prev_percent: Option<u64> = None;

    while let Some((cur_local, cur_remote)) = queue.pop_front() {
        let mut rd = tokio::fs::read_dir(&cur_local).await?;
        while let Some(entry) = rd.next_entry().await? {
            let meta = entry.metadata().await?;
            let name = entry.file_name();
            let name = name.to_string_lossy().into_owned();
            if name == "." || name == ".." {
                continue;
            }
            let child_local = entry.path();
            let child_remote = format!("{cur_remote}/{name}");
            if meta.is_dir() {
                afc.mk_dir(&child_remote).await.ok();
                queue.push_back((child_local, child_remote));
            } else if meta.is_file() {
                afc_upload_file_from_path(afc, &child_local, &child_remote).await?;
                // update progress after successful upload
                uploaded_files = uploaded_files.saturating_add(1);
                if total_files > 0 {
                    let mut percent = (uploaded_files * 100) / total_files;
                    if percent > 100 {
                        percent = 100;
                    }
                    // only print when percent increased by at least 5% since last print,
                    // or on first print / final 100%
                    let should_print = prev_percent
                        .map(|p| percent >= p.saturating_add(5))
                        .unwrap_or(true)
                        || percent == 100;
                    if should_print {
                        let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
                        println!(
                            "[{} INFO  idevice::afc_upload_dir] Upload files to device progress: {}%",
                            ts, percent
                        );
                        prev_percent = Some(percent);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Upload a file to `PublicStaging` and return its InstallationProxy path
async fn upload_file_to_public_staging<P: AsRef<[u8]>>(
    provider: &dyn IdeviceProvider,
    file: P,
) -> Result<InstallPackage, IdeviceError> {
    // Connect to AFC via the generic service connector
    let mut afc = AfcClient::connect(provider).await?;

    ensure_public_staging(&mut afc).await?;

    let file = file.as_ref();

    let package_type = determine_package_type(&file).await?;

    let remote_path = format!("{PUBLIC_STAGING}/{}", package_type.get_remote_file()?);

    let _ = afc.remove_all(&remote_path).await;
    afc_upload_file(&mut afc, file, &remote_path).await?;

    let options = match package_type {
        PackageType::Ipcc => plist!({"PackageType": "CarrierBundle"}),
        PackageType::Ipa(build_id) => plist!({"CFBundleIdentifier": build_id}),
        PackageType::Unknown => plist!({}),
    };

    Ok(InstallPackage {
        remote_package_path: remote_path,
        options,
    })
}

/// Upload a local file path to `PublicStaging` and return its InstallationProxy path.
async fn upload_path_to_public_staging(
    provider: &dyn IdeviceProvider,
    local_path: impl AsRef<Path>,
) -> Result<InstallPackage, IdeviceError> {
    let mut afc = AfcClient::connect(provider).await?;

    ensure_public_staging(&mut afc).await?;

    let local_path = local_path.as_ref();
    let package_file = tokio::fs::File::open(local_path).await?;
    let mut package_reader = BufReader::new(package_file);
    let package_type = determine_package_type_from_reader(&mut package_reader).await?;

    let remote_path = format!("{PUBLIC_STAGING}/{}", package_type.get_remote_file()?);

    let _ = afc.remove_all(&remote_path).await;
    afc_upload_file_from_path(&mut afc, local_path, &remote_path).await?;

    let options = match package_type {
        PackageType::Ipcc => plist!({"PackageType": "CarrierBundle"}),
        PackageType::Ipa(build_id) => plist!({"CFBundleIdentifier": build_id}),
        PackageType::Unknown => plist!({}),
    };

    Ok(InstallPackage {
        remote_package_path: remote_path,
        options,
    })
}

/// Upload a file to `PublicStaging` over RSD and return its InstallationProxy path
#[cfg(feature = "rsd")]
async fn upload_file_to_public_staging_rsd<P: AsRef<[u8]>>(
    provider: &mut impl RsdProvider,
    handshake: &mut rsd::RsdHandshake,
    file: P,
) -> Result<InstallPackage, IdeviceError> {
    let mut afc = AfcClient::connect_rsd(provider, handshake).await?;

    ensure_public_staging(&mut afc).await?;

    let file = file.as_ref();

    let package_type = determine_package_type(&file).await?;

    let remote_path = format!("{PUBLIC_STAGING}/{}", package_type.get_remote_file()?);

    let _ = afc.remove_all(&remote_path).await;
    afc_upload_file(&mut afc, file, &remote_path).await?;

    let options = match package_type {
        PackageType::Ipcc => plist!({"PackageType": "CarrierBundle"}),
        PackageType::Ipa(build_id) => plist!({"CFBundleIdentifier": build_id}),
        PackageType::Unknown => plist!({}),
    };

    Ok(InstallPackage {
        remote_package_path: remote_path,
        options,
    })
}

/// Upload a local file path to `PublicStaging` over RSD and return its InstallationProxy path.
#[cfg(feature = "rsd")]
async fn upload_path_to_public_staging_rsd(
    provider: &mut impl RsdProvider,
    handshake: &mut rsd::RsdHandshake,
    local_path: impl AsRef<Path>,
) -> Result<InstallPackage, IdeviceError> {
    let mut afc = AfcClient::connect_rsd(provider, handshake).await?;

    ensure_public_staging(&mut afc).await?;

    let local_path = local_path.as_ref();
    let package_file = tokio::fs::File::open(local_path).await?;
    let mut package_reader = BufReader::new(package_file);
    let package_type = determine_package_type_from_reader(&mut package_reader).await?;

    let remote_path = format!("{PUBLIC_STAGING}/{}", package_type.get_remote_file()?);

    let _ = afc.remove_all(&remote_path).await;
    afc_upload_file_from_path(&mut afc, local_path, &remote_path).await?;

    let options = match package_type {
        PackageType::Ipcc => plist!({"PackageType": "CarrierBundle"}),
        PackageType::Ipa(build_id) => plist!({"CFBundleIdentifier": build_id}),
        PackageType::Unknown => plist!({}),
    };

    Ok(InstallPackage {
        remote_package_path: remote_path,
        options,
    })
}

/// Upload a file to `PublicStaging` over RSD, reporting AFC upload progress.
#[cfg(feature = "rsd")]
#[allow(dead_code)]
async fn upload_file_to_public_staging_rsd_callback<P: AsRef<[u8]>, Fut, S>(
    provider: &mut impl RsdProvider,
    handshake: &mut rsd::RsdHandshake,
    file: P,
    callback: impl Fn((u64, S)) -> Fut,
    state: S,
) -> Result<InstallPackage, IdeviceError>
where
    Fut: Future<Output = ()>,
    S: Clone,
{
    let mut afc = AfcClient::connect_rsd(provider, handshake).await?;

    ensure_public_staging(&mut afc).await?;

    let file = file.as_ref();

    let package_type = determine_package_type(&file).await?;

    let remote_path = format!("{PUBLIC_STAGING}/{}", package_type.get_remote_file()?);

    let _ = afc.remove_all(&remote_path).await;
    afc_upload_file_callback(&mut afc, file, &remote_path, callback, state).await?;

    let options = match package_type {
        PackageType::Ipcc => plist!({"PackageType": "CarrierBundle"}),
        PackageType::Ipa(build_id) => plist!({"CFBundleIdentifier": build_id}),
        PackageType::Unknown => plist!({}),
    };

    Ok(InstallPackage {
        remote_package_path: remote_path,
        options,
    })
}

/// Upload a local file path to `PublicStaging` over RSD, reporting AFC upload progress.
#[cfg(feature = "rsd")]
async fn upload_path_to_public_staging_rsd_callback<Fut, S>(
    provider: &mut impl RsdProvider,
    handshake: &mut rsd::RsdHandshake,
    local_path: impl AsRef<Path>,
    callback: impl Fn((u64, S)) -> Fut,
    state: S,
) -> Result<InstallPackage, IdeviceError>
where
    Fut: Future<Output = ()>,
    S: Clone,
{
    let mut afc = AfcClient::connect_rsd(provider, handshake).await?;

    ensure_public_staging(&mut afc).await?;

    let local_path = local_path.as_ref();
    let package_file = tokio::fs::File::open(local_path).await?;
    let mut package_reader = BufReader::new(package_file);
    let package_type = determine_package_type_from_reader(&mut package_reader).await?;

    let remote_path = format!("{PUBLIC_STAGING}/{}", package_type.get_remote_file()?);

    let _ = afc.remove_all(&remote_path).await;
    afc_upload_file_from_path_callback(&mut afc, local_path, &remote_path, callback, state).await?;

    let options = match package_type {
        PackageType::Ipcc => plist!({"PackageType": "CarrierBundle"}),
        PackageType::Ipa(build_id) => plist!({"CFBundleIdentifier": build_id}),
        PackageType::Unknown => plist!({}),
    };

    Ok(InstallPackage {
        remote_package_path: remote_path,
        options,
    })
}

/// Recursively Upload a directory of file to `PublicStaging`
async fn upload_dir_to_public_staging<P: AsRef<Path>>(
    provider: &dyn IdeviceProvider,
    file: P,
) -> Result<InstallPackage, IdeviceError> {
    let mut afc = AfcClient::connect(provider).await?;

    ensure_public_staging(&mut afc).await?;

    let file = file.as_ref();
    let remote_folder_name = file
        .iter()
        .next_back()
        .map(|x| x.to_string_lossy().to_string())
        .unwrap_or(IPA_REMOTE_FILE.to_string());

    let remote_path = format!("{PUBLIC_STAGING}/{remote_folder_name}");

    let _ = afc.remove_all(&remote_path).await;
    afc_upload_dir(&mut afc, file, &remote_path).await?;

    Ok(InstallPackage {
        remote_package_path: remote_path,
        options: plist!({"PackageType": "Developer"}),
    })
}

/// Recursively upload a directory to `PublicStaging` over RSD.
#[cfg(feature = "rsd")]
async fn upload_dir_to_public_staging_rsd<P: AsRef<Path>>(
    provider: &mut impl RsdProvider,
    handshake: &mut rsd::RsdHandshake,
    file: P,
) -> Result<InstallPackage, IdeviceError> {
    let mut afc = AfcClient::connect_rsd(provider, handshake).await?;

    ensure_public_staging(&mut afc).await?;

    let file = file.as_ref();
    let remote_folder_name = file
        .iter()
        .next_back()
        .map(|x| x.to_string_lossy().to_string())
        .unwrap_or(IPA_REMOTE_FILE.to_string());

    let remote_path = format!("{PUBLIC_STAGING}/{remote_folder_name}");

    let _ = afc.remove_all(&remote_path).await;
    afc_upload_dir(&mut afc, file, &remote_path).await?;

    Ok(InstallPackage {
        remote_package_path: remote_path,
        options: plist!({"PackageType": "Developer"}),
    })
}

pub async fn prepare_file_upload(
    provider: &dyn IdeviceProvider,
    data: impl AsRef<[u8]>,
    caller_options: Option<plist::Value>,
) -> Result<InstallPackage, IdeviceError> {
    let InstallPackage {
        remote_package_path,
        options,
    } = upload_file_to_public_staging(provider, data).await?;
    let full_options = plist!({
        :<? caller_options,
        :< options,
    });

    Ok(InstallPackage {
        remote_package_path,
        options: full_options,
    })
}

pub async fn prepare_path_upload(
    provider: &dyn IdeviceProvider,
    local_path: impl AsRef<Path>,
    caller_options: Option<plist::Value>,
) -> Result<InstallPackage, IdeviceError> {
    let InstallPackage {
        remote_package_path,
        options,
    } = upload_path_to_public_staging(provider, local_path).await?;
    let full_options = plist!({
        :<? caller_options,
        :< options,
    });

    Ok(InstallPackage {
        remote_package_path,
        options: full_options,
    })
}

#[cfg(feature = "rsd")]
pub async fn prepare_file_upload_rsd(
    provider: &mut impl RsdProvider,
    handshake: &mut rsd::RsdHandshake,
    data: impl AsRef<[u8]>,
    caller_options: Option<plist::Value>,
) -> Result<InstallPackage, IdeviceError> {
    let InstallPackage {
        remote_package_path,
        options,
    } = upload_file_to_public_staging_rsd(provider, handshake, data).await?;
    let full_options = plist!({
        :<? caller_options,
        :< options,
    });

    Ok(InstallPackage {
        remote_package_path,
        options: full_options,
    })
}

#[cfg(feature = "rsd")]
pub async fn prepare_path_upload_rsd(
    provider: &mut impl RsdProvider,
    handshake: &mut rsd::RsdHandshake,
    local_path: impl AsRef<Path>,
    caller_options: Option<plist::Value>,
) -> Result<InstallPackage, IdeviceError> {
    let InstallPackage {
        remote_package_path,
        options,
    } = upload_path_to_public_staging_rsd(provider, handshake, local_path).await?;
    let full_options = plist!({
        :<? caller_options,
        :< options,
    });

    Ok(InstallPackage {
        remote_package_path,
        options: full_options,
    })
}

#[cfg(feature = "rsd")]
pub async fn prepare_file_upload_with_callback_rsd<Fut, S>(
    provider: &mut impl RsdProvider,
    handshake: &mut rsd::RsdHandshake,
    data: impl AsRef<[u8]>,
    caller_options: Option<plist::Value>,
    callback: impl Fn((u64, S)) -> Fut,
    state: S,
) -> Result<InstallPackage, IdeviceError>
where
    Fut: Future<Output = ()>,
    S: Clone,
{
    let InstallPackage {
        remote_package_path,
        options,
    } = upload_file_to_public_staging_rsd_callback(provider, handshake, data, callback, state)
        .await?;
    let full_options = plist!({
        :<? caller_options,
        :< options,
    });

    Ok(InstallPackage {
        remote_package_path,
        options: full_options,
    })
}

#[cfg(feature = "rsd")]
pub async fn prepare_path_upload_with_callback_rsd<Fut, S>(
    provider: &mut impl RsdProvider,
    handshake: &mut rsd::RsdHandshake,
    local_path: impl AsRef<Path>,
    caller_options: Option<plist::Value>,
    callback: impl Fn((u64, S)) -> Fut,
    state: S,
) -> Result<InstallPackage, IdeviceError>
where
    Fut: Future<Output = ()>,
    S: Clone,
{
    let InstallPackage {
        remote_package_path,
        options,
    } = upload_path_to_public_staging_rsd_callback(
        provider, handshake, local_path, callback, state,
    )
    .await?;
    let full_options = plist!({
        :<? caller_options,
        :< options,
    });

    Ok(InstallPackage {
        remote_package_path,
        options: full_options,
    })
}

pub async fn prepare_dir_upload(
    provider: &dyn IdeviceProvider,
    local_path: impl AsRef<Path>,
    caller_options: Option<plist::Value>,
) -> Result<InstallPackage, IdeviceError> {
    let InstallPackage {
        remote_package_path,
        options,
    } = upload_dir_to_public_staging(provider, &local_path).await?;

    let full_options = plist!({
        :<? caller_options,
        :< options,
    });

    Ok(InstallPackage {
        remote_package_path,
        options: full_options,
    })
}

#[cfg(feature = "rsd")]
pub async fn prepare_dir_upload_rsd(
    provider: &mut impl RsdProvider,
    handshake: &mut rsd::RsdHandshake,
    local_path: impl AsRef<Path>,
    caller_options: Option<plist::Value>,
) -> Result<InstallPackage, IdeviceError> {
    let InstallPackage {
        remote_package_path,
        options,
    } = upload_dir_to_public_staging_rsd(provider, handshake, &local_path).await?;

    let full_options = plist!({
        :<? caller_options,
        :< options,
    });

    Ok(InstallPackage {
        remote_package_path,
        options: full_options,
    })
}
