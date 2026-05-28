use flate2::read::GzDecoder;
use semver::Version;
use sha2::{Digest, Sha256};
use std::os::unix::process::CommandExt;
use std::{
    error::Error,
    ffi::OsStr,
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    process::Command,
};
use tar::Archive;

const VERSIONS_MOUNT_POINT: &str = "/versions";
const MOUNT_POINT: &str = "/boot-data";
const BACKEND_BINARY_NAME: &str = "single-node-orchestrator-backend";

type AppResult<T> = Result<T, Box<dyn Error>>;

#[derive(Debug)]
struct VersionedArchive {
    version: Version,
    path: PathBuf,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("auto-updater failed: {error}");
        std::process::exit(1);
    }
}

fn run() -> AppResult<()> {
    let versions_dir = Path::new(VERSIONS_MOUNT_POINT);
    let archive = latest_verified_archive(&versions_dir)?;

    println!(
        "Selected verified version {} from {}",
        archive.version,
        archive.path.display()
    );

    let mount_point = Path::new(MOUNT_POINT);
    mount_ramdisk(mount_point)?;
    println!("Mounted ramdisk at {}", mount_point.display());

    unpack_archive(&archive.path, mount_point)?;
    println!(
        "Unpacked {} to {}",
        archive.path.display(),
        mount_point.display()
    );

    exec_backend(mount_point)?;

    Ok(())
}

fn latest_verified_archive(versions_dir: &Path) -> AppResult<VersionedArchive> {
    if !versions_dir.is_dir() {
        return Err(format!(
            "versions directory does not exist: {}",
            versions_dir.display()
        )
        .into());
    }

    let mut archives = Vec::new();

    for entry in fs::read_dir(versions_dir)? {
        let entry = entry?;

        if !entry.file_type()?.is_file() {
            continue;
        }

        let Some(version) = version_from_archive_name(&entry.file_name()) else {
            continue;
        };

        archives.push(VersionedArchive {
            version,
            path: entry.path(),
        });
    }

    if archives.is_empty() {
        return Err(format!(
            "no semantic-versioned .tar.gz archives found in {}",
            versions_dir.display()
        )
        .into());
    }

    archives.sort_by(|left, right| right.version.cmp(&left.version));
    let mut failures = Vec::new();

    for archive in archives {
        match verify_archive_sha256(&archive.path) {
            Ok(()) => return Ok(archive),
            Err(error) => {
                eprintln!(
                    "Skipping version {} from {}: {error}",
                    archive.version,
                    archive.path.display()
                );
                failures.push(format!("{}: {error}", archive.version));
            }
        }
    }

    Err(format!(
        "no semantic-versioned .tar.gz archives in {} passed SHA-256 verification: {}",
        versions_dir.display(),
        failures.join("; ")
    )
    .into())
}

fn version_from_archive_name(file_name: &OsStr) -> Option<Version> {
    let file_name = file_name.to_str()?;
    let version_text = file_name.strip_suffix(".tar.gz")?.trim_start_matches('v');

    Version::parse(version_text).ok()
}

fn verify_archive_sha256(archive_path: &Path) -> AppResult<()> {
    let expected_path = sha256_sidecar_path(archive_path)?;
    let expected = read_expected_sha256(&expected_path)?;
    let actual = calculate_sha256(archive_path)?;

    if actual != expected {
        return Err(format!(
            "SHA-256 mismatch for {}: expected {expected}, got {actual}",
            archive_path.display()
        )
        .into());
    }

    Ok(())
}

fn sha256_sidecar_path(archive_path: &Path) -> AppResult<PathBuf> {
    let file_name = archive_path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| {
            format!(
                "archive path has no valid file name: {}",
                archive_path.display()
            )
        })?;

    Ok(archive_path.with_file_name(format!("{file_name}.sha256")))
}

fn read_expected_sha256(path: &Path) -> AppResult<String> {
    let contents = fs::read_to_string(path)?;
    let hash = contents
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .and_then(|line| line.split_whitespace().next())
        .ok_or_else(|| format!("SHA-256 file is empty: {}", path.display()))?;

    if hash.len() != 64 || !hash.chars().all(|character| character.is_ascii_hexdigit()) {
        return Err(format!("invalid SHA-256 hash in {}", path.display()).into());
    }

    Ok(hash.to_ascii_lowercase())
}

fn calculate_sha256(path: &Path) -> AppResult<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];

    loop {
        let bytes_read = file.read(&mut buffer)?;

        if bytes_read == 0 {
            break;
        }

        hasher.update(&buffer[..bytes_read]);
    }

    Ok(hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut output = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }

    output
}

fn mount_ramdisk(mount_point: &Path) -> AppResult<()> {
    fs::create_dir_all(mount_point)?;

    if let Some(filesystem_type) = mounted_filesystem_type(mount_point)? {
        if filesystem_type == "tmpfs" {
            return Ok(());
        }

        return Err(format!(
            "{} is already mounted as {filesystem_type}, not tmpfs",
            mount_point.display()
        )
        .into());
    }

    let status = Command::new("mount")
        .arg("-t")
        .arg("tmpfs")
        .arg("-o")
        .arg("mode=0755")
        .arg("tmpfs")
        .arg(mount_point)
        .status()?;

    if !status.success() {
        return Err(format!(
            "failed to mount tmpfs at {} with status {status}",
            mount_point.display()
        )
        .into());
    }

    Ok(())
}

fn mounted_filesystem_type(mount_point: &Path) -> AppResult<Option<String>> {
    let mounts = match fs::read_to_string("/proc/mounts") {
        Ok(mounts) => mounts,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let target = mount_point.to_string_lossy();

    for line in mounts.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();

        if fields.len() >= 3 && unescape_proc_mount_field(fields[1]) == target {
            return Ok(Some(fields[2].to_owned()));
        }
    }

    Ok(None)
}

fn unescape_proc_mount_field(field: &str) -> String {
    field
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn unpack_archive(archive_path: &Path, destination: &Path) -> AppResult<()> {
    let archive_file = File::open(archive_path)?;
    let decoder = GzDecoder::new(archive_file);
    let mut archive = Archive::new(decoder);

    for entry in archive.entries()? {
        entry?.unpack_in(destination)?;
    }

    Ok(())
}

fn exec_backend(unpacked_dir: &Path) -> AppResult<()> {
    let backend_path = unpacked_dir.join(BACKEND_BINARY_NAME);

    println!("Starting {}", backend_path.display());

    Err(Command::new(&backend_path).exec().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_semver_archive_name() {
        assert_eq!(
            version_from_archive_name(OsStr::new("1.2.3.tar.gz")),
            Some(Version::new(1, 2, 3))
        );
    }

    #[test]
    fn parses_v_prefixed_semver_archive_name() {
        assert_eq!(
            version_from_archive_name(OsStr::new("v1.2.3.tar.gz")),
            Some(Version::new(1, 2, 3))
        );
    }

    #[test]
    fn ignores_non_semver_archive_name() {
        assert_eq!(version_from_archive_name(OsStr::new("latest.tar.gz")), None);
    }
}
