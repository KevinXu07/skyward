//! Replace the recovery executable and configuration in a tested image,
//! optionally adding named regular files. Unchanged records are copied verbatim, including inodes,
//! ownership, permissions, timestamps, links, and archive ordering.
//!
//! Uses Skyward's production boot-image and AVB writers, the cpio crate for
//! record I/O, the reference LZ4 CLI for legacy compression, and lz4_flex as an
//! independent decoder. This host utility does not extract a Unix filesystem.

#[path = "../../../crates/skyward-pack/src/avb.rs"]
mod avb;
#[path = "../../../crates/skyward-bootimg/src/image.rs"]
mod image;

use anyhow::{Context, Result, ensure};
use cpio::{NewcBuilder, NewcReader};
use image::BootImage;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

const PARTITION_BYTES: usize = 104_857_600;
const RECOVERY: &str = "system/bin/recovery";
const CONFIG: &str = "skyward/device.toml";

struct Addition {
    path: String,
    mode: u32,
    data: Vec<u8>,
}

struct Record {
    header: cpio::newc::Entry,
    start: usize,
    data_start: usize,
    end: usize,
}

struct Archive {
    bytes: Vec<u8>,
    records: Vec<Record>,
    trailer_start: usize,
}

impl Archive {
    fn decode(compressed: &[u8]) -> Result<Self> {
        ensure!(compressed.starts_with(&[0x02, 0x21, 0x4c, 0x18]), "not legacy LZ4");
        let mut bytes = Vec::new();
        lz4_flex::frame::FrameDecoder::new(compressed)
            .read_to_end(&mut bytes)
            .context("decompress legacy LZ4")?;
        let mut rest = Cursor::new(bytes.as_slice());
        let mut records = Vec::new();
        let mut names = BTreeSet::new();
        let trailer_start;
        loop {
            let start = rest.position() as usize;
            let mut reader = NewcReader::new(rest).context("read cpio record")?;
            let header = reader.entry().clone();
            let data_start = reader.offset()? as usize;
            rest = reader.to_writer(std::io::sink())?;
            let end = rest.position() as usize;
            ensure!(end <= bytes.len(), "truncated cpio record {}", header.name());
            ensure!(end.is_multiple_of(4), "unaligned cpio record {}", header.name());
            if header.is_trailer() {
                ensure!(header.file_size() == 0, "nonempty cpio trailer");
                ensure!(bytes[end..].iter().all(|b| *b == 0), "unexpected archive after trailer");
                trailer_start = start;
                break;
            }
            ensure!(names.insert(header.name().to_owned()), "duplicate cpio path {}", header.name());
            records.push(Record { header, start, data_start, end });
        }
        Ok(Self { bytes, records, trailer_start })
    }

    fn data(&self, record: &Record) -> &[u8] {
        &self.bytes[record.data_start..record.data_start + record.header.file_size() as usize]
    }

    fn find(&self, name: &str) -> Result<&Record> {
        self.records.iter().find(|r| r.header.name() == name).with_context(|| format!("missing {name}"))
    }

    fn patched(&self, replacements: &BTreeMap<&str, Vec<u8>>, additions: &[Addition]) -> Result<Vec<u8>> {
        for name in replacements.keys() {
            let e = &self.find(name)?.header;
            ensure!(e.mode() & 0o170000 == 0o100000, "{name} is not a regular file");
            ensure!(e.nlink() == 1, "{name} is hard-linked");
        }
        let mut out = Vec::new();
        for record in &self.records {
            let e = &record.header;
            if let Some(data) = replacements.get(e.name()) {
                let mut writer = NewcBuilder::new(e.name())
                    .ino(e.ino())
                    .mode(e.mode())
                    .uid(e.uid())
                    .gid(e.gid())
                    .nlink(e.nlink())
                    .mtime(e.mtime())
                    .dev_major(e.dev_major())
                    .dev_minor(e.dev_minor())
                    .rdev_major(e.rdev_major())
                    .rdev_minor(e.rdev_minor())
                    .write(&mut out, u32::try_from(data.len())?);
                writer.write_all(data)?;
                writer.finish()?;
            } else {
                out.extend_from_slice(&self.bytes[record.start..record.end]);
            }
        }
        let mut names: BTreeSet<_> = self.records.iter().map(|r| r.header.name().to_string()).collect();
        let mut ino = self.records.iter().map(|r| r.header.ino()).max().unwrap_or(0);
        for add in additions {
            ensure!(
                !add.path.contains('\\') && add.path.split('/').all(|p| !p.is_empty() && p != "." && p != ".."),
                "invalid added archive path {}", add.path
            );
            ensure!(names.insert(add.path.clone()), "added path already exists: {}", add.path);
            let parent = add.path.rsplit_once('/').context("added file needs an existing parent")?.0;
            ensure!(self.find(parent)?.header.mode() & 0o170000 == 0o040000, "parent is not a directory: {parent}");
            ensure!(matches!(add.mode, 0o644 | 0o755), "unsupported added file mode");
            ino = ino.checked_add(1).context("cpio inode overflow")?;
            let mut writer = NewcBuilder::new(&add.path)
                .ino(ino).mode(0o100000 | add.mode).uid(0).gid(0).nlink(1).mtime(0)
                .write(&mut out, u32::try_from(add.data.len())?);
            writer.write_all(&add.data)?;
            writer.finish()?;
        }
        out.extend_from_slice(&self.bytes[self.trailer_start..]);
        Ok(out)
    }
}

fn metadata(e: &cpio::newc::Entry) -> [u32; 10] {
    [
        e.ino(), e.mode(), e.uid(), e.gid(), e.nlink(), e.mtime(),
        e.dev_major(), e.dev_minor(), e.rdev_major(), e.rdev_minor(),
    ]
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn compress(lz4: &Path, archive: Vec<u8>) -> Result<Vec<u8>> {
    let mut child = Command::new(lz4)
        .args(["-l", "-12", "--favor-decSpeed", "-c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("start reference LZ4 compressor")?;
    let mut stdin = child.stdin.take().context("compressor stdin")?;
    let writer = std::thread::spawn(move || stdin.write_all(&archive));
    let out = child.wait_with_output().context("run reference LZ4 compressor")?;
    writer.join().expect("compressor writer").context("write compressor stdin")?;
    ensure!(out.status.success(), "LZ4 failed: {}", String::from_utf8_lossy(&out.stderr));
    Ok(out.stdout)
}

fn u32be(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64be(bytes: &[u8], at: usize) -> usize {
    usize::try_from(u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap())).unwrap()
}

fn validate_avb(bytes: &[u8]) -> Result<Value> {
    ensure!(bytes.len() == PARTITION_BYTES, "incorrect partition size");
    let footer_at = bytes.len() - 64;
    let footer = &bytes[footer_at..];
    ensure!(&footer[..4] == b"AVBf", "missing AVB footer");
    ensure!(u32be(footer, 4) == 1 && u32be(footer, 8) == 0, "unexpected AVB footer version");
    let image_size = u64be(footer, 12);
    let vbmeta_at = u64be(footer, 20);
    let vbmeta_size = u64be(footer, 28);
    ensure!(image_size <= vbmeta_at && vbmeta_at.is_multiple_of(4096), "invalid vbmeta offset");
    ensure!(vbmeta_size >= 256 && vbmeta_at + vbmeta_size <= footer_at, "invalid vbmeta bounds");
    let vbmeta = &bytes[vbmeta_at..vbmeta_at + vbmeta_size];
    ensure!(&vbmeta[..4] == b"AVB0", "missing vbmeta header");
    ensure!(u32be(vbmeta, 4) == 1 && u32be(vbmeta, 8) == 0, "unexpected libavb version");
    let authentication_size = u64be(vbmeta, 12);
    let auxiliary_size = u64be(vbmeta, 20);
    ensure!(authentication_size == 0 && u32be(vbmeta, 28) == 0, "expected algorithm NONE");
    ensure!(256 + auxiliary_size == vbmeta_size, "vbmeta size mismatch");
    let descriptor_at = 256 + u64be(vbmeta, 96);
    let descriptor_size = u64be(vbmeta, 104);
    ensure!(descriptor_size >= 132 && descriptor_at + descriptor_size <= vbmeta.len(), "invalid descriptor bounds");
    let descriptor = &vbmeta[descriptor_at..descriptor_at + descriptor_size];
    ensure!(u64be(descriptor, 0) == 2, "expected hash descriptor");
    ensure!(16 + u64be(descriptor, 8) == descriptor_size, "descriptor size mismatch");
    ensure!(u64be(descriptor, 16) == image_size, "hash image size mismatch");
    ensure!(&descriptor[24..30] == b"sha256", "expected SHA256");
    ensure!(descriptor[30..56].iter().all(|b| *b == 0), "invalid hash algorithm");
    let name_len = u32be(descriptor, 56) as usize;
    let salt_len = u32be(descriptor, 60) as usize;
    let digest_len = u32be(descriptor, 64) as usize;
    ensure!(u32be(descriptor, 68) == 0, "unexpected hash flags");
    ensure!(salt_len == 32 && digest_len == 32, "unexpected salt/digest length");
    ensure!(132 + name_len + salt_len + digest_len <= descriptor.len(), "invalid hash fields");
    let name = &descriptor[132..132 + name_len];
    let salt = &descriptor[132 + name_len..132 + name_len + salt_len];
    let digest = &descriptor[132 + name_len + salt_len..132 + name_len + salt_len + digest_len];
    ensure!(name == b"recovery", "incorrect AVB partition");
    let expected = Sha256::new().chain_update(salt).chain_update(&bytes[..image_size]).finalize();
    ensure!(digest == expected.as_slice(), "AVB salted hash mismatch");
    ensure!(salt == Sha256::digest(&bytes[..image_size]).as_slice(), "salt mismatch");
    ensure!(bytes[image_size..vbmeta_at].iter().all(|b| *b == 0), "invalid pre-vbmeta padding");
    ensure!(bytes[vbmeta_at + vbmeta_size..footer_at].iter().all(|b| *b == 0), "invalid partition padding");
    Ok(json!({
        "footer_version": "1.0",
        "algorithm": "NONE",
        "partition": "recovery",
        "hash_algorithm": "sha256",
        "original_image_bytes": image_size,
        "vbmeta_offset": vbmeta_at,
        "vbmeta_bytes": vbmeta_size,
        "salted_digest_verified": true
    }))
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    ensure!(matches!(args.len(), 7 | 8), "usage: skyward-native-repack BASE BINARY CONFIG OUT LZ4 REPORT [ADDITIONS.json]");
    let base_path = Path::new(&args[1]);
    let binary_path = Path::new(&args[2]);
    let config_path = Path::new(&args[3]);
    let out_path = Path::new(&args[4]);
    let lz4_path = Path::new(&args[5]);
    let report_path = Path::new(&args[6]);
    ensure!(!out_path.exists(), "output already exists: {}", out_path.display());
    let base_bytes = fs::read(base_path).context("read base image")?;
    ensure!(base_bytes.len() == PARTITION_BYTES, "base is not a 100 MiB recovery");
    let mut boot = BootImage::read(base_path)?;
    ensure!(boot.header.header_version() == 4, "expected Android boot header v4");
    ensure!(boot.kernel.is_empty(), "expected kernel-less recovery");
    ensure!(boot.header.v4_signature_size == Some(0), "base has a boot signature");
    let old_ramdisk_bytes = boot.ramdisk.len();
    let old = Archive::decode(&boot.ramdisk)?;
    ensure!(!old.records.iter().any(|r| r.header.name() == "FFiles" || r.header.name().starts_with("twres")), "not a native Skyward base");
    let init = old.data(old.find("system/etc/init/hw/init.rc")?);
    ensure!(String::from_utf8_lossy(init).contains("service phoenix_recovery /system/bin/true"), "Phoenix fix missing");
    for name in ["init", "skyward/system-init", "skyward/MiSansVF.ttf", "skyward/KirkMono-Regular.ttf"] {
        old.find(name)?;
    }
    let binary = fs::read(binary_path).context("read native executable")?;
    ensure!(binary.starts_with(b"\x7fELF\x02\x01"), "not an ELF64 little-endian executable");
    ensure!(u16::from_le_bytes(binary[18..20].try_into()?) == 183, "not AArch64");
    let config = fs::read(config_path).context("read device configuration")?;
    let replacements = BTreeMap::from([(RECOVERY, binary), (CONFIG, config)]);
    let mut additions = Vec::new();
    if let Some(path) = args.get(7) {
        let specs: Value = serde_json::from_slice(&fs::read(path)?).context("read additions manifest")?;
        for spec in specs.as_array().context("additions must be a JSON array")? {
            let path = spec["path"].as_str().context("addition needs path")?.to_string();
            let source = spec["source"].as_str().context("addition needs source")?;
            let mode = u32::try_from(spec["mode"].as_u64().context("addition needs numeric mode")?)?;
            let data = fs::read(source).with_context(|| format!("read added file {source}"))?;
            additions.push(Addition { path, mode, data });
        }
    }
    let archive = old.patched(&replacements, &additions)?;
    let archive_size = archive.len();
    println!("Packing {} cpio records, {} bytes", old.records.len(), archive_size);
    boot.ramdisk = compress(lz4_path, archive)?;
    println!("Compressed ramdisk: {} bytes", boot.ramdisk.len());
    let image = boot.to_bytes()?;
    let output = avb::footed(&image, "recovery", PARTITION_BYTES, &Sha256::digest(&image))?;
    fs::OpenOptions::new().write(true).create_new(true).open(out_path)?.write_all(&output)?;
    // Verify what was actually written, using the production boot-image reader.
    let written = fs::read(out_path)?;
    ensure!(written == output, "image changed while writing");
    let avb = validate_avb(&written)?;
    let check = BootImage::parse(&written)?;
    ensure!(check.kernel == boot.kernel, "kernel changed");
    ensure!(check.header.header_version() == 4 && check.header.v4_signature_size == Some(0), "header changed");
    let mut old_header = base_bytes[..4096].to_vec();
    let mut new_header = written[..4096].to_vec();
    old_header[12..16].fill(0);
    new_header[12..16].fill(0);
    ensure!(old_header == new_header, "header changed outside ramdisk_size");
    ensure!(image.len() == check.header.bootsig_position(), "boot-image section boundary mismatch");
    let new = Archive::decode(&check.ramdisk)?;
    ensure!(new.bytes.len() == archive_size, "decompressed archive size mismatch");
    ensure!(new.records.len() == old.records.len() + additions.len(), "unexpected cpio record count");
    let mut changed = Vec::new();
    for (before, after) in old.records.iter().zip(&new.records) {
        let name = before.header.name();
        ensure!(name == after.header.name(), "cpio record ordering changed");
        ensure!(metadata(&before.header) == metadata(&after.header), "metadata changed for {name}");
        if let Some(expected) = replacements.get(name) {
            ensure!(new.data(after) == expected, "replacement mismatch for {name}");
            ensure!(old.data(before) != new.data(after), "{name} was not updated");
            changed.push(json!({
                "path": name,
                "previous_bytes": before.header.file_size(),
                "new_bytes": after.header.file_size(),
                "previous_sha256": sha256(old.data(before)),
                "new_sha256": sha256(new.data(after)),
                "metadata_preserved": true
            }));
        } else {
            ensure!(
                old.bytes[before.start..before.end] == new.bytes[after.start..after.end],
                "unchanged cpio record differs: {name}"
            );
        }
    }
    ensure!(changed.len() == replacements.len(), "replacement count mismatch");
    let mut added = Vec::new();
    for spec in &additions {
        let record = new.find(&spec.path)?;
        let h = &record.header;
        ensure!(h.mode() == 0o100000 | spec.mode && h.uid() == 0 && h.gid() == 0 && h.nlink() == 1, "bad added metadata");
        ensure!(new.data(record) == spec.data, "added contents differ: {}", spec.path);
        added.push(json!({"path": spec.path, "mode": format!("{:o}", h.mode()), "bytes": spec.data.len(), "sha256": sha256(&spec.data)}));
    }
    ensure!(old.bytes[old.trailer_start..] == new.bytes[new.trailer_start..], "cpio trailer changed");
    let image_sha256 = sha256(&written);
    let report = json!({
        "base_image": base_path.display().to_string(),
        "base_sha256": sha256(&base_bytes),
        "output_image": out_path.display().to_string(),
        "output_bytes": written.len(),
        "output_sha256": image_sha256,
        "boot_header_version": 4,
        "kernel_bytes": check.kernel.len(),
        "header_only_ramdisk_size_changed": true,
        "ramdisk_compression": "legacy LZ4, reference lz4 1.10.0 -l -12 --favor-decSpeed",
        "previous_ramdisk_compressed_bytes": old_ramdisk_bytes,
        "ramdisk_compressed_bytes": check.ramdisk.len(),
        "ramdisk_uncompressed_bytes": archive_size,
        "cpio_entries": new.records.len(),
        "unchanged_cpio_entries": old.records.len() - replacements.len(),
        "unchanged_cpio_records_identical": true,
        "all_cpio_metadata_preserved": true,
        "cpio_trailer_preserved": true,
        "phoenix_fix_preserved": true,
        "usb_init_files_preserved": true,
        "replacements": changed,
        "additions": added,
        "avb": avb,
        "ioctlshim_injected": false,
        "device_boot_tested": false,
        "fbe_decryption_tested": false
    });
    fs::write(report_path, serde_json::to_string_pretty(&report)? + "\n")?;
    let checksum_path = out_path.with_extension("img.sha256");
    let filename = out_path.file_name().context("output filename")?.to_string_lossy();
    fs::write(&checksum_path, format!("{image_sha256}  {filename}\n"))?;
    println!("Verified {} entries; {} files replaced, {} added", new.records.len(), replacements.len(), additions.len());
    println!("SHA256 {image_sha256}");
    println!("Image {}", out_path.display());
    println!("Report {}", report_path.display());
    Ok(())
}
