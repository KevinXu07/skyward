//! The phone maker's update server: which system is the newest for the
//! installed one, asked the way the stock updater asks it, and where the
//! full package of that system is.

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use serde::Deserialize;

/// The key and first block the stock updater seals its questions with,
/// and the server its answers, when no account is signed in.
const KEY: &[u8; 16] = b"miuiotavalided11";
const IV: &[u8; 16] = b"0102030405060708";

/// The stock updater's version the server is told of, which it asks of an
/// Android 15 or later.
const UPDATER: &str = "9.3.7";

/// What the server says when it has answered.
const ANSWERED: u32 = 2000;

type Sealer = cbc::Encryptor<aes::Aes128>;
type Opener = cbc::Decryptor<aes::Aes128>;

/// The installed system, as the server is told of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// ro.product.mod_device: the phone, and after it the region its system
    /// is for, such as `_global`; the Chinese system has none.
    pub device: String,
    /// The system's version, such as OS3.0.308.0.WMACNXM.
    pub version: String,
    /// ro.build.version.release.
    pub android: String,
    pub unlocked: bool,
}

impl Installed {
    /// The region the server knows the system's by: what follows the
    /// phone's name in its device name, the European one under its own.
    fn region(&self) -> String {
        match self.device.split_once('_').map(|(_, rest)| rest) {
            None => "CN".into(),
            Some("global") => "MI".into(),
            Some("eea_global") => "EU".into(),
            Some(rest) => rest.trim_end_matches("_global").to_uppercase(),
        }
    }

    /// The question, as the stock updater puts it.
    pub fn question(&self) -> String {
        let region = self.region();
        let language = if region == "CN" { "zh_CN" } else { "en_US" };
        // A system whose version says it is for developers is on their
        // branch; any other on the stable one.
        let branch = if self.version.to_uppercase().ends_with(".DEV") { "X" } else { "F" };
        let mut q = serde_json::json!({
            "b": branch,
            "c": self.android,
            "d": self.device,
            "f": "1",
            "id": "",
            "l": language,
            "ov": self.version,
            "p": self.device,
            "pn": self.device,
            "r": region,
            "security": "",
            "token": "",
            "unlock": if self.unlocked { "1" } else { "0" },
            "v": format!("MIUI-{}", self.version),
        });
        if self.android.split('.').next().and_then(|major| major.parse::<u32>().ok()).is_some_and(|major| major >= 15) {
            q["options"] = serde_json::json!({ "av": UPDATER });
        }
        q.to_string()
    }
}

/// A question sealed, as the form carries it.
pub fn seal(question: &str) -> String {
    let sealed = Sealer::new(KEY.into(), IV.into()).encrypt_padded_vec_mut::<Pkcs7>(question.as_bytes());
    base64::engine::general_purpose::URL_SAFE.encode(sealed)
}

/// An answer opened.
pub fn open(answer: &str) -> Result<String> {
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(answer.trim())
        .context("the update server's answer is not sealed the way it seals them")?;
    let opened = Opener::new(KEY.into(), IV.into())
        .decrypt_padded_vec_mut::<Pkcs7>(&sealed)
        .map_err(|_| anyhow::anyhow!("the update server's answer does not open with its key"))?;
    String::from_utf8(opened).context("the update server's answer is not text")
}

/// The newest system, and where its full package is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    /// The package's own name.
    pub name: String,
    /// Where it can be downloaded, best first. The server signs each for a
    /// day only.
    pub urls: Vec<String>,
    /// The package's MD5, in hex.
    pub md5: String,
    /// Port maintainers' manifests use SHA-256; MIUI still supplies MD5.
    pub sha256: Option<String>,
    /// How big the server says it is, such as 7.1G, in units of 1024.
    pub size: String,
    /// How many bytes it is, as where it is downloaded from says; none
    /// until that is asked.
    pub length: Option<u64>,
}

impl Release {
    pub fn checksum(&self) -> crate::download::Sum {
        match &self.sha256 {
            Some(sum) => crate::download::Sum::Sha256(sum.clone()),
            None => crate::download::Sum::Md5(self.md5.clone()),
        }
    }
}

/// Why the server gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unanswered {
    /// The network joined wants a login in a browser first.
    Login,
    /// The network joined does not reach the internet: why.
    Offline(String),
    /// The server could not be asked, or its answer not read: why.
    Failed(String),
}

#[derive(Deserialize)]
struct Answer {
    #[serde(rename = "Code")]
    code: Option<Code>,
    #[serde(rename = "LatestRom")]
    latest: Option<Rom>,
    #[serde(rename = "MirrorList", default)]
    mirrors: Vec<String>,
}

#[derive(Deserialize)]
struct Code {
    code: u32,
    message: Option<String>,
}

#[derive(Deserialize)]
struct Rom {
    version: String,
    filename: String,
    md5: String,
    filesize: String,
}

/// The newest system the opened `answer` tells of; none when the server
/// knows of none for the installed system.
pub fn release(answer: &str) -> Result<Option<Release>> {
    let a: Answer = serde_json::from_str(answer).context("read the update server's answer")?;
    if let Some(code) = &a.code {
        ensure!(
            code.code == ANSWERED,
            "the update server answered {}{}",
            code.code,
            code.message.as_deref().map(|m| format!(" ({m})")).unwrap_or_default()
        );
    }
    let Some(rom) = a.latest else { return Ok(None) };
    let name = rom.filename.split('?').next().unwrap_or_default().to_string();
    ensure!(!name.is_empty() && !name.contains('/'), "the update server names the package {}", rom.filename);
    // A mirror that keeps to HTTPS comes before one that does not.
    let mut mirrors = a.mirrors;
    mirrors.sort_by_key(|m| !m.starts_with("https://"));
    let urls = mirrors.iter().map(|m| format!("{}/{}/{}", m.trim_end_matches('/'), rom.version, rom.filename)).collect::<Vec<_>>();
    if urls.is_empty() {
        bail!("the update server says of no place to download {name}");
    }
    Ok(Some(Release { version: rom.version, name, urls, md5: rom.md5.to_lowercase(), sha256: None, size: rom.filesize, length: None }))
}

#[derive(Deserialize)]
struct Manifest {
    schema: u32,
    device: String,
    release: Option<ManifestRelease>,
}

#[derive(Deserialize)]
struct ManifestRelease {
    version: String,
    name: String,
    urls: Vec<String>,
    sha256: String,
    bytes: u64,
}

/// A full port ROM from its maintainer. Identity is matched against the
/// configured hardware codename, never the Xiaomi donor's properties.
pub fn manifest(answer: &str, installed: &Installed) -> Result<Option<Release>> {
    let m: Manifest = serde_json::from_str(answer).context("read the port's update manifest")?;
    ensure!(m.schema == 1, "unsupported update manifest schema {}", m.schema);
    ensure!(m.device == installed.device, "the manifest is for {}, this phone is {}", m.device, installed.device);
    let Some(r) = m.release else { return Ok(None) };
    ensure!(!r.version.trim().is_empty(), "the manifest has no ROM version");
    ensure!(
        r.name.ends_with(".zip") && !r.name.contains(['/', '\\', ':', '\0'])
            && !r.name.chars().any(char::is_control),
        "the manifest has an invalid package name"
    );
    ensure!(!r.urls.is_empty() && r.urls.iter().all(|u| u.starts_with("https://")), "all package URLs must use HTTPS");
    ensure!(r.bytes > 0, "the manifest has an empty package");
    ensure!(r.sha256.len() == 64 && r.sha256.bytes().all(|b| b.is_ascii_hexdigit()), "the manifest has an invalid SHA-256");
    if r.version == installed.version {
        return Ok(None);
    }
    Ok(Some(Release {
        version: r.version, name: r.name, urls: r.urls, md5: String::new(),
        sha256: Some(r.sha256.to_lowercase()), size: format!("{} B", r.bytes), length: Some(r.bytes),
    }))
}

pub fn ask_manifest(agent: &ureq::Agent, server: &str, installed: &Installed) -> Result<Option<Release>> {
    let mut response = agent.get(server).header("Accept", "application/json").call().with_context(|| format!("ask {server}"))?;
    ensure!(response.status().is_success(), "{server} answered {}", response.status());
    let body = response.body_mut().read_to_string().with_context(|| format!("read {server}"))?;
    manifest(&body, installed)
}

/// How many bytes the package at `url` is, as its server says.
pub fn length(agent: &ureq::Agent, url: &str) -> Result<u64> {
    let head = agent.head(url).call().context("ask the server about the package")?;
    ensure!(head.status().is_success(), "the server answered {}", head.status());
    crate::download::content_length(head.headers()).context("the server does not say how long the package is")
}

/// Ask `server` which system is the newest for `installed`.
pub fn ask(agent: &ureq::Agent, server: &str, installed: &Installed) -> Result<Option<Release>> {
    let q = seal(&installed.question());
    let mut response = agent
        .post(server)
        .send_form([("q", q.as_str()), ("t", ""), ("s", "1")])
        .with_context(|| format!("ask {server}"))?;
    let status = response.status();
    ensure!(status.is_success(), "{server} answered {status}");
    let body = response.body_mut().read_to_string().with_context(|| format!("read the answer of {server}"))?;
    release(&open(&body)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thirteen_ultra() -> Installed {
        Installed { device: "ishtar".into(), version: "OS3.0.306.0.WMACNXM".into(), android: "16".into(), unlocked: true }
    }

    #[test]
    fn the_question_says_what_the_stock_updater_says() {
        let q: serde_json::Value = serde_json::from_str(&thirteen_ultra().question()).unwrap();
        assert_eq!(q["d"], "ishtar");
        assert_eq!(q["pn"], "ishtar");
        assert_eq!(q["r"], "CN");
        assert_eq!(q["l"], "zh_CN");
        assert_eq!(q["b"], "F");
        assert_eq!(q["ov"], "OS3.0.306.0.WMACNXM");
        assert_eq!(q["v"], "MIUI-OS3.0.306.0.WMACNXM");
        assert_eq!(q["unlock"], "1");
        assert_eq!(q["options"]["av"], UPDATER);
        let older = Installed { android: "14".into(), ..thirteen_ultra() };
        let q: serde_json::Value = serde_json::from_str(&older.question()).unwrap();
        assert!(q.get("options").is_none(), "only Android 15 and later is asked the updater's version");
    }

    #[test]
    fn a_region_is_read_from_the_device_name() {
        let region = |device: &str| Installed { device: device.into(), ..thirteen_ultra() }.region();
        assert_eq!(region("ishtar"), "CN");
        assert_eq!(region("nuwa_global"), "MI");
        assert_eq!(region("nuwa_eea_global"), "EU");
        assert_eq!(region("nuwa_in_global"), "IN");
        assert_eq!(region("nuwa_tw_global"), "TW");
    }

    #[test]
    fn a_question_sealed_opens_again_as_the_server_opens_it() {
        let q = thirteen_ultra().question();
        let sealed = seal(&q);
        assert!(!sealed.contains('+') && !sealed.contains('/'), "sealed for a form, as the stock updater does");
        let standard = base64::engine::general_purpose::STANDARD.encode(base64::engine::general_purpose::URL_SAFE.decode(&sealed).unwrap());
        assert_eq!(open(&standard).unwrap(), q);
        assert!(open("not sealed").is_err());
    }

    /// What the server answered of the 13 Ultra's OS3.0.306.0.WMACNXM on
    /// 2026-10-22, with the parts that do not matter here left out.
    const ANSWERED_306: &str = r#"{"UserLevel":9,"LatestRom":{"type":"rom","device":"ishtar","name":"3.0.308.0.WMACNXM","md5":"E3D01BE14A3CF95D8E1171A1A2A28EB9","codebase":"16.0","branch":"F","filename":"ishtar-ota_full-OS3.0.308.0.WMACNXM-user-16.0-e3d01be14a.zip?t=1792686801&s=eb90f665fb7c903a898efb9c8c5e297d","filesize":"7.1G","version":"OS3.0.308.0.WMACNXM","changelog":{"系统":[{"txt":"修复 系统稳定性偶现问题，提升用户体验"}],"相机":[{"txt":"优化 拍照速度"},{"txt":"修复 偶现闪退"}]},"Erase":0},"CurrentRom":{"version":"OS3.0.306.0.WMACNXM","filename":"ishtar-ota_full-OS3.0.306.0.WMACNXM-user-16.0-42184b59d7.zip"},"IncrementRom":{"type":"ota","filename":"ishtar-ota_incremental-OS3.0.306.0.WMACNXM-OS3.0.308.0.WMACNXM-user-16.0-33f55688b4.zip?t=1792686801&s=cc6f4b0ca2124927b494954ab13cf29c"},"MirrorList":["http://superota.d.miui.com","https://ultimateota.d.miui.com","https://superota.d.miui.com"],"Code":{"code":2000,"message":"success"}}"#;

    #[test]
    fn the_answer_gives_the_newest_full_package_and_where_it_is() {
        let r = release(ANSWERED_306).unwrap().expect("the server knows a newer system");
        assert_eq!(r.version, "OS3.0.308.0.WMACNXM");
        assert_eq!(r.name, "ishtar-ota_full-OS3.0.308.0.WMACNXM-user-16.0-e3d01be14a.zip");
        assert_eq!(r.md5, "e3d01be14a3cf95d8e1171a1a2a28eb9");
        assert_eq!(r.size, "7.1G");
        assert_eq!(
            r.urls,
            [
                "https://ultimateota.d.miui.com/OS3.0.308.0.WMACNXM/ishtar-ota_full-OS3.0.308.0.WMACNXM-user-16.0-e3d01be14a.zip?t=1792686801&s=eb90f665fb7c903a898efb9c8c5e297d",
                "https://superota.d.miui.com/OS3.0.308.0.WMACNXM/ishtar-ota_full-OS3.0.308.0.WMACNXM-user-16.0-e3d01be14a.zip?t=1792686801&s=eb90f665fb7c903a898efb9c8c5e297d",
                "http://superota.d.miui.com/OS3.0.308.0.WMACNXM/ishtar-ota_full-OS3.0.308.0.WMACNXM-user-16.0-e3d01be14a.zip?t=1792686801&s=eb90f665fb7c903a898efb9c8c5e297d",
            ]
        );
        assert_eq!(r.length, None, "the length is asked of where the package is");
    }

    #[test]
    fn an_answer_with_nothing_or_a_failure_says_so() {
        assert_eq!(release(r#"{"Code":{"code":2000,"message":"success"},"MirrorList":[]}"#).unwrap(), None);
        let e = release(r#"{"Code":{"code":2001,"message":"device not found"}}"#).unwrap_err();
        assert_eq!(e.to_string(), "the update server answered 2001 (device not found)");
        let nowhere = r#"{"LatestRom":{"version":"V","filename":"a.zip","md5":"m","filesize":"1G"},"MirrorList":[]}"#;
        assert!(release(nowhere).is_err(), "a package with no place to download it from");
    }

    #[test]
    fn a_port_manifest_matches_hardware_and_requires_a_full_digest() {
        let installed = Installed { device: "rmx5010".into(), ..thirteen_ultra() };
        let answer = serde_json::json!({
            "schema": 1, "device": "rmx5010",
            "release": {
                "version": "OS4-port-r2", "name": "rmx5010-port-r2.zip",
                "urls": ["https://updates.example/rmx5010-port-r2.zip"],
                "sha256": "A".repeat(64), "bytes": 123456
            }
        });
        let r = manifest(&answer.to_string(), &installed).unwrap().unwrap();
        assert_eq!(r.checksum(), crate::download::Sum::Sha256("a".repeat(64)));
        assert_eq!(r.length, Some(123456));
        assert!(manifest(&answer.to_string(), &thirteen_ultra()).is_err());
        let same = Installed { version: "OS4-port-r2".into(), ..installed.clone() };
        assert_eq!(manifest(&answer.to_string(), &same).unwrap(), None);
        for (key, value) in [
            ("name", serde_json::json!("../recovery.zip")),
            ("name", serde_json::json!("..\\recovery.zip")),
            ("urls", serde_json::json!(["http://updates.example/rom.zip"])),
            ("urls", serde_json::json!([])),
            ("sha256", serde_json::json!("a".repeat(63))),
            ("sha256", serde_json::json!("g".repeat(64))),
            ("bytes", serde_json::json!(0)),
        ] {
            let mut bad = answer.clone();
            bad["release"][key] = value;
            assert!(manifest(&bad.to_string(), &installed).is_err(), "{key}");
        }
        assert_eq!(manifest(r#"{"schema":1,"device":"rmx5010","release":null}"#, &installed).unwrap(), None);
    }
}
