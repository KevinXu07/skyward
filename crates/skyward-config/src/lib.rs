use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

/// Recovery ramdisk files Skyward reads, adds or changes, as archive paths
/// (they sit under `/` once the kernel unpacks the ramdisk).
pub mod ramdisk {
    /// The device configuration, copied from `devices/<codename>.toml`.
    pub const CONFIG: &str = "skyward/device.toml";
    /// The UI typeface.
    pub const FONT: &str = "skyward/MiSansVF.ttf";
    /// The terminal's monospaced typeface.
    pub const MONO: &str = "skyward/KirkMono-Regular.ttf";
    /// The monospaced typeface's licence, which travels with every copy of
    /// it.
    pub const MONO_LICENSE: &str = "skyward/KirkMono-OFL.txt";
    /// The recovery service binary init starts.
    pub const RECOVERY: &str = "system/bin/recovery";
    /// The first program of a system installed beside the installed one,
    /// which Skyward puts in that system's init_boot image: linked
    /// statically, since it runs before any system's libraries are there.
    pub const SYSTEM_INIT: &str = "skyward/system-init";
    /// The commands install scripts written for other recoveries run that
    /// Skyward answers itself: 7za, avbctl, resetprop and zstd, which a
    /// stock recovery does not carry, and unzip, whose stock version holds
    /// all that `-p` takes out in memory. Each is a link to the recovery
    /// service binary beside it, which runs the command it is started as.
    pub const COMMANDS: [&str; 5] =
        ["system/bin/7za", "system/bin/avbctl", "system/bin/resetprop", "system/bin/unzip", "system/bin/zstd"];
    /// The first property file init loads in recovery mode.
    pub const PROP_DEFAULT: &str = "prop.default";
    /// The scheduling profiles libprocessgroup reads.
    pub const TASK_PROFILES: &str = "system/etc/task_profiles.json";
    /// Recovery variants of libprocessgroup use /etc directly.
    pub const RECOVERY_TASK_PROFILES: &str = "etc/task_profiles.json";
    pub const CGROUPS: &str = "etc/cgroups.json";
    /// The init rules that set up file transfer's USB function.
    pub const MTP_RC: &str = "system/etc/init/skyward-mtp.rc";
    pub const LOGD_RC: &str = "system/etc/init/skyward-logd.rc";

    /// Whether the running root is Skyward's recovery ramdisk.
    pub fn in_recovery() -> bool {
        std::path::Path::new("/").join(CONFIG).exists()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeviceConfig {
    pub device: Device,
    #[serde(default)]
    pub display: Display,
    #[serde(default)]
    pub modules: Modules,
    #[serde(default)]
    pub touch: Touch,
    /// What is written as soon as the recovery service starts.
    #[serde(default)]
    pub boot: Boot,
    #[serde(default)]
    pub partitions: Partitions,
    /// Where the firmware the phone's drivers ask for is, on phones whose
    /// recovery leaves it out of their reach.
    #[serde(default)]
    pub firmware: Option<FirmwarePartition>,
    #[serde(default, rename = "service")]
    pub services: Vec<Service>,
    /// Recovery-specific runtime settings for automatically discovered key
    /// services. Their programs, sockets and interfaces still come from
    /// the installed system.
    #[serde(default, rename = "key_service")]
    pub key_services: Vec<ServiceOverride>,
    /// The vibration motor's click, on phones that have one.
    #[serde(default)]
    pub haptics: Option<Haptics>,
    /// The recovery's own logd, on phones whose recovery leaves out
    /// libraries it needs.
    #[serde(default)]
    pub logd: Option<Logd>,
    /// Files the phone's own init hands to an account as it boots, before
    /// the programs that open them start; a recovery runs none of init's
    /// boot actions.
    #[serde(default)]
    pub owners: Vec<Owners>,
    #[serde(default)]
    pub wipe: Wipe,
    #[serde(default)]
    pub backup: Backup,
    /// The phone's WLAN, on phones whose driver the recovery brings up.
    #[serde(default)]
    pub wlan: Option<Wlan>,
    /// Where the phone maker answers which system is the newest, on phones
    /// whose server the recovery knows.
    #[serde(default)]
    pub update: Option<Update>,
    /// The repository publishing this build's device images.
    #[serde(default)]
    pub self_update: SelfUpdate,
    /// The stock build the recovery is made on.
    #[serde(default)]
    pub stock: Option<Stock>,
}

/// The stock build a recovery is made on: the phone maker's full update
/// package of it, whose recovery partition the recovery is built on top
/// of, and that partition as it should come out of the package.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Stock {
    /// The build's version, such as OS4.0.4.0.XPACNXM.
    pub version: String,
    /// Where the package is downloaded from, over HTTPS.
    pub package: String,
    /// The recovery partition's SHA-256, in lowercase hex.
    pub recovery: String,
}

/// What brings the phone's WLAN up inside a recovery, which loads none of
/// it: the driver, what it reads as it starts, and the phone's own
/// wpa_supplicant, which joins networks.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Wlan {
    /// The driver's kernel modules; what they depend on loads first.
    pub modules: Vec<String>,
    /// What is written once they are in, each value to its file, such as
    /// what tells a platform driver it may start the chip.
    #[serde(default)]
    pub writes: Vec<Write>,
    /// Files the driver asks the kernel's firmware loader for that are not
    /// where the loader looks in a recovery.
    #[serde(default)]
    pub firmware: Vec<Firmware>,
    /// The network interface the driver makes.
    pub interface: String,
    /// First boot can spend time waiting for the modem's optional MAC
    /// service before falling back to the chip's own address.
    #[serde(default = "default_interface_timeout")]
    pub interface_timeout_secs: u64,
    /// The phone's own wpa_supplicant.
    pub supplicant: String,
    /// Directories for its LD_LIBRARY_PATH, searched in order and before
    /// the libraries of the vendor interface the phone was built against.
    #[serde(default)]
    pub libraries: Vec<String>,
    /// The service it registers with the service directory as it starts,
    /// which the directory takes only from a program the running system
    /// describes.
    pub service: String,
    /// The page the stock system asks over plain HTTP to tell whether a
    /// network reaches the internet, which answers 204 with nothing.
    pub probe: String,
}

/// A value written to a file, such as a switch in sysfs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Write {
    pub path: String,
    pub value: String,
}

/// The partition holding the firmware images of a phone's processors and
/// radios, which their drivers ask the kernel's firmware loader for, and of
/// the apps its secure world runs. It is mounted where and as the phone's
/// own table mounts it, and shown as well at the folder whose image folder
/// the recovery's own ueventd looks in.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FirmwarePartition {
    /// The partition's name, without the slot it is of.
    pub partition: String,
    /// Remote processors to start after the firmware is mounted, by their
    /// sysfs `name`. First-stage init may have loaded their driver before
    /// the images were available. Processors already running are left up.
    #[serde(default)]
    pub processors: Vec<String>,
}

/// A file a driver asks the firmware loader for, and where it is.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Firmware {
    /// The name the driver asks for, from the top of the loader's folders.
    pub name: String,
    /// Where the file is: a path in the running recovery, or from the top
    /// of `partition`.
    pub path: String,
    /// A partition the recovery does not keep mounted, which is mounted
    /// read-only while the file is read.
    #[serde(default)]
    pub partition: Option<String>,
}

/// The phone maker's update server, which the stock updater asks about the
/// installed system.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Update {
    /// Where the questions are sent.
    pub server: String,
    #[serde(default)]
    pub protocol: UpdateProtocol,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateProtocol {
    #[default]
    Miui,
    Manifest,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct SelfUpdate {
    pub enabled: bool,
    /// owner/repository on GitHub; its releases use Skyward's zip names.
    pub repository: String,
}

impl Default for SelfUpdate {
    fn default() -> Self {
        Self { enabled: true, repository: "kirklin/skyward".into() }
    }
}

/// What a backup takes in and leaves out beyond what every Android phone
/// keeps the same.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Backup {
    /// The partitions that keep the baseband's settings, with the phone's
    /// own identity, and the sensors' calibration.
    #[serde(default)]
    pub efs: Vec<String>,
    /// Folders in the data partition, from its top, that the phone's own
    /// secure world keeps in step with itself, as its own storage and the
    /// fingerprint templates: an older copy written back would not open.
    /// A `*` stands for any one name.
    #[serde(default)]
    pub data_skipped: Vec<String>,
}

/// What erasing on the wipe page takes in beyond the places every Android
/// phone keeps the same.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Wipe {
    /// Folders in the data partition where the phone's own programs keep
    /// their logs and dumps: their files go with the logs and crash
    /// records, the folders staying.
    #[serde(default)]
    pub logs: Vec<String>,
}

/// The data partition, which the folders erasing takes in are in.
const DATA: &str = "/data";

/// The vibration motor, played through the kernel's force-feedback events:
/// its click, a waveform its driver keeps or one made from samples at the
/// motor's resonant frequency, which the driver plays as they are given,
/// and the ticks of the screen going off by the power key, made too.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Haptics {
    /// The driver's number for a click waveform it keeps, on phones whose
    /// driver plays the waveforms it keeps.
    #[serde(default)]
    pub click: Option<i16>,
    /// The file the driver says the motor's resonant frequency in, in
    /// tenths of a hertz whatever its label.
    pub resonance: String,
    /// A period in microseconds to read when the measured frequency is
    /// still zero. Qualcomm's driver exposes its device-tree period even
    /// before its first closed-loop measurement.
    #[serde(default)]
    pub period: Option<String>,
    pub strength: Strength,
}

/// How strongly the click plays, each as a share of the most its waveform
/// drives the motor with. The strength slider goes from the lightest to the
/// strongest, each step the same factor stronger.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
pub struct Strength {
    pub lightest: f32,
    pub strongest: f32,
}

/// What the recovery's own logd, which keeps what programs log for
/// logcat, needs from the installed system before it can start.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Logd {
    /// An executable to copy into the recovery when its ramdisk omits
    /// logd. With none, use the executable already in the ramdisk.
    #[serde(default)]
    pub program: Option<String>,
    /// Event tag definitions matching the installed system's log records.
    #[serde(default)]
    pub event_tags: Option<String>,
    /// Libraries of the installed system it loads that the recovery's own
    /// library folder lacks, put there before it is started.
    pub libraries: Vec<String>,
}

/// Files the phone's own init hands to one account as it boots, each given
/// the same mode, as a run of its chown and chmod lines does: device nodes,
/// and the kernel's switches that the phone's own programs open.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Owners {
    pub user: String,
    pub group: String,
    /// The mode init's chmod lines give them, written as an octal number.
    pub mode: u32,
    pub paths: Vec<String>,
}

/// A name as each language the pages speak writes it: Chinese in
/// simplified and in traditional characters, and English.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Names {
    pub hans: String,
    pub hant: String,
    pub en: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Device {
    pub codename: String,
    #[serde(default)]
    pub brand: String,
    #[serde(default)]
    pub model: String,
    /// Prefer the installed system's market name. A port may identify
    /// itself as its donor; those devices use their configured model.
    #[serde(default = "default_true")]
    pub model_from_system: bool,
    #[serde(default = "default_true")]
    pub ab: bool,
    /// SoC marketing name shown on the About page.
    #[serde(default)]
    pub soc: Option<Names>,
    /// System property that carries the vendor OS version.
    #[serde(default = "default_os_version_prop")]
    pub os_version_prop: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Display {
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    #[serde(default)]
    pub density: u32,
    /// Marketed screen diagonal in inches.
    #[serde(default)]
    pub diagonal: Option<f32>,
    /// How round the screen's corners are, as a radius in pixels; a page
    /// sliding over another rounds its leading corners to it.
    #[serde(default)]
    pub corner_radius: u32,
    /// Black out pixels outside the display's rounded corners where the
    /// recovery has no system compositor to provide that mask.
    #[serde(default)]
    pub mask_corners: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Modules {
    /// Partitions the phone keeps its kernel modules on, searched in order.
    #[serde(default = "default_module_sources")]
    pub sources: Vec<String>,
    /// Modules the recovery loads at startup that first-stage init leaves
    /// out, such as the touchscreen driver. Dependencies come from the
    /// source's modules.dep and load first.
    #[serde(default)]
    pub load: Vec<String>,
}

impl Default for Modules {
    fn default() -> Self {
        Self { sources: default_module_sources(), load: Vec::new() }
    }
}

/// The touchscreen, on phones whose touch controller is to be told
/// something before a recovery can read touches from it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Touch {
    /// What is written once the touchscreen's input device has appeared,
    /// each value to its file: the driver makes that device as the last
    /// step of starting the controller.
    #[serde(default)]
    pub writes: Vec<Write>,
}

/// What is written as soon as the recovery service starts, in every mode it
/// starts in and before anything that may fail: a phone maker's watchdog
/// that resets a phone whose boot does not complete in time is told so
/// here, so that neither a partition that cannot be mounted nor fastboot,
/// which mounts none, leaves it armed. Each is written again once the
/// configured modules are loaded, for a file a module makes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Boot {
    #[serde(default)]
    pub writes: Vec<Write>,
}

/// Partitions as the phone itself mounts them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Partitions {
    /// Partitions the phone's own programs and drivers use where its own
    /// table mounts them, mounted there as that table says before any of
    /// them starts.
    #[serde(default)]
    pub mounted: Vec<String>,
}

/// A program from the phone's own partitions that the recovery keeps
/// running, such as the touch processing of a panel that hands raw frames
/// to the host.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Service {
    pub path: String,
    /// What the program is given after its own path, as init gives a
    /// service the words after its path.
    #[serde(default)]
    pub args: Vec<String>,
    /// Directories for LD_LIBRARY_PATH, searched in order.
    #[serde(default)]
    pub libraries: Vec<String>,
    /// The program runs once, to its end, as a service of init's marked
    /// oneshot does: it is not started again, the programs after it start
    /// once it has ended, and it has to end well.
    #[serde(default)]
    pub oneshot: bool,
    /// A property the program sets once it is ready for the rest. Programs
    /// are started in the order they are written, and one that says it has
    /// something to wait for holds up the ones after it.
    #[serde(default)]
    pub ready_property: Option<String>,
    /// The exact value that makes the property ready. With none, any
    /// nonempty value is accepted, as older device configurations expect.
    #[serde(default)]
    pub ready_property_value: Option<String>,
    /// How long the program may take to become ready, in seconds.
    #[serde(default)]
    pub ready_timeout_secs: Option<u64>,
    /// A service the program registers with the phone's service directory
    /// once it is ready.
    #[serde(default)]
    pub ready_service: Option<String>,
    /// Services the program registers besides that one, which the
    /// directory takes only when they are described to it as well.
    #[serde(default)]
    pub registers: Vec<String>,
    /// A service the program registers with the other directory, the one
    /// the phone's hardware services of the older kind use. It is written
    /// as the interface and then which of them it is.
    #[serde(default)]
    pub ready_hardware_service: Option<String>,
    /// Where one model's hardware comes in more than one build, the
    /// installed system's own properties say which build it is: the program
    /// runs only where the property has this value.
    #[serde(default)]
    pub when: Option<Property>,
    /// The user the program runs as, as the phone's own init runs it, by
    /// the name Android gives the account; root where none is given. What
    /// the program makes in the data partition is then that user's, as it
    /// is when the phone runs it, and the phone's own copy of the program
    /// can still read and remove it.
    #[serde(default)]
    pub user: Option<String>,
    /// Its group and then the others it is in, as init's group line names
    /// them.
    #[serde(default)]
    pub groups: Vec<String>,
    /// What it may do of what only root may, as init's capabilities line
    /// names it: it keeps these alone, through its change of user.
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// What a recovery must do differently from the installed system when
/// starting one of its key services. Options left out keep the values
/// read from the phone's own init scripts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ServiceOverride {
    pub path: String,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub groups: Option<Vec<String>>,
    #[serde(default)]
    pub capabilities: Option<Vec<String>>,
    #[serde(default)]
    pub libraries: Option<Vec<String>>,
    #[serde(default)]
    pub ready_timeout_secs: Option<u64>,
}

impl ServiceOverride {
    /// Apply only to the named program. Nothing about what it registers,
    /// what it waits for, its arguments or its sockets is replaced.
    pub fn apply(&self, service: &mut Service) -> bool {
        if self.path != service.path {
            return false;
        }
        if let Some(user) = &self.user {
            service.user = Some(user.clone());
        }
        if let Some(groups) = &self.groups {
            service.groups = groups.clone();
        }
        if let Some(capabilities) = &self.capabilities {
            service.capabilities = capabilities.clone();
        }
        if let Some(libraries) = &self.libraries {
            service.libraries = libraries.clone();
        }
        if let Some(timeout) = self.ready_timeout_secs {
            service.ready_timeout_secs = Some(timeout);
        }
        true
    }
}

/// The kernel's capabilities, by the names init's capabilities lines give
/// them, in the order the kernel numbers them.
const CAPABILITIES: [&str; 41] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "FOWNER",
    "FSETID",
    "KILL",
    "SETGID",
    "SETUID",
    "SETPCAP",
    "LINUX_IMMUTABLE",
    "NET_BIND_SERVICE",
    "NET_BROADCAST",
    "NET_ADMIN",
    "NET_RAW",
    "IPC_LOCK",
    "IPC_OWNER",
    "SYS_MODULE",
    "SYS_RAWIO",
    "SYS_CHROOT",
    "SYS_PTRACE",
    "SYS_PACCT",
    "SYS_ADMIN",
    "SYS_BOOT",
    "SYS_NICE",
    "SYS_RESOURCE",
    "SYS_TIME",
    "SYS_TTY_CONFIG",
    "MKNOD",
    "LEASE",
    "AUDIT_WRITE",
    "AUDIT_CONTROL",
    "SETFCAP",
    "MAC_OVERRIDE",
    "MAC_ADMIN",
    "SYSLOG",
    "WAKE_ALARM",
    "BLOCK_SUSPEND",
    "AUDIT_READ",
    "PERFMON",
    "BPF",
    "CHECKPOINT_RESTORE",
];

/// The kernel's number for a capability, by the name init's capabilities
/// line gives it.
pub fn capability(name: &str) -> Option<u32> {
    CAPABILITIES.iter().position(|c| *c == name).map(|n| n as u32)
}

/// A property of the installed system, and a value it may have.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Property {
    pub property: String,
    pub value: String,
}

impl Service {
    /// Whether the observed value is the readiness signal this program
    /// promises. A false boolean must not satisfy a wait for true.
    pub fn property_ready(&self, value: Option<&str>) -> bool {
        self.ready_property.is_some()
            && value.is_some_and(|value| match &self.ready_property_value {
                Some(expected) => value == expected,
                None => !value.is_empty(),
            })
    }

    pub fn ready_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.ready_timeout_secs.unwrap_or(20))
    }

    /// Whether the program, or a directory it loads libraries from, is
    /// under `dir`: without what is mounted there it cannot start again.
    pub fn uses(&self, dir: &Path) -> bool {
        Path::new(&self.path).starts_with(dir) || self.libraries.iter().any(|l| Path::new(l).starts_with(dir))
    }

    /// Whether the program is this phone's to run, by the installed
    /// system's own properties.
    pub fn runs_on(&self, props: &HashMap<String, String>) -> bool {
        self.when.as_ref().is_none_or(|p| props.get(&p.property) == Some(&p.value))
    }
}

fn default_true() -> bool {
    true
}

fn default_os_version_prop() -> String {
    "ro.build.display.id".into()
}

fn default_module_sources() -> Vec<String> {
    vec!["vendor_boot".into(), "vendor_dlkm".into(), "vendor".into()]
}

fn default_interface_timeout() -> u64 {
    20
}

/// The phone a device configuration is for, read on its own: the
/// configuration a newer build of Skyward carries may hold what this build
/// does not read.
pub fn codename(text: &str) -> Result<String> {
    #[derive(Deserialize)]
    struct Named {
        device: NamedDevice,
    }
    #[derive(Deserialize)]
    struct NamedDevice {
        codename: String,
    }
    let named: Named = toml::from_str(text).context("parse device config")?;
    Ok(named.device.codename)
}

/// These are paths on Android, even when a Windows host builds the image.
/// Host Path::is_absolute would reject every valid Android absolute path.
fn android_file(path: &str) -> bool {
    path.starts_with('/') && path.split('/').skip(1).all(|p| {
        !p.is_empty() && p != "." && p != ".." && !p.contains(['\\', '\0'])
    })
}

impl DeviceConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let text = std::fs::read_to_string(p)
            .with_context(|| format!("read config {}", p.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let cfg: DeviceConfig = toml::from_str(text).context("parse device config")?;
        for log in &cfg.wipe.logs {
            ensure!(
                android_file(log.trim_end_matches('/')) && log.starts_with("/data/") && log.trim_end_matches('/') != DATA,
                "[wipe] logs: {log} is not a folder inside {DATA}"
            );
        }
        for name in &cfg.backup.efs {
            ensure!(!name.is_empty() && !name.contains('/'), "[backup] efs: {name} is not a partition's name");
        }
        if let Some(firmware) = &cfg.firmware {
            let name = &firmware.partition;
            ensure!(!name.is_empty() && !name.contains('/'), "[firmware] partition: {name} is not a partition's name");
            for processor in &firmware.processors {
                ensure!(
                    !processor.is_empty() && !processor.contains('/') && !processor.contains(char::is_whitespace),
                    "[firmware] processors: {processor:?} is not a remote processor's name"
                );
            }
        }
        for name in &cfg.partitions.mounted {
            ensure!(!name.is_empty() && !name.contains('/'), "[partitions] mounted: {name} is not a partition's name");
        }
        for s in cfg.services.iter().filter(|s| s.oneshot) {
            let waits = s.ready_property.is_some() || s.ready_service.is_some() || s.ready_hardware_service.is_some();
            ensure!(
                !waits && s.registers.is_empty(),
                "[[service]] {}: a program run once is ready when it ends, and registers nothing",
                s.path
            );
        }
        for s in &cfg.services {
            ensure!(
                s.ready_property_value.is_none() || s.ready_property.is_some(),
                "[[service]] {}: ready_property_value needs ready_property",
                s.path
            );
            ensure!(s.ready_timeout_secs != Some(0), "[[service]] {}: ready_timeout_secs must be positive", s.path);
            ensure!(s.user.is_none() || !s.groups.is_empty(), "[[service]] {}: a program given a user is given its group too", s.path);
            for name in s.user.iter().chain(&s.groups) {
                ensure!(!name.is_empty() && !name.contains(char::is_whitespace), "[[service]] {}: {name:?} is not an account's name", s.path);
            }
            for name in &s.capabilities {
                ensure!(capability(name).is_some(), "[[service]] {}: {name} is not a capability init knows", s.path);
            }
        }
        let mut overridden = std::collections::BTreeSet::new();
        for s in &cfg.key_services {
            ensure!(
                s.path.starts_with('/') && !s.path.contains('\\')
                    && s.path.split('/').skip(1).all(|part| !part.is_empty() && part != "." && part != ".."),
                "[[key_service]] {}: path must name a program from the root of the phone",
                s.path
            );
            ensure!(overridden.insert(&s.path), "[[key_service]] {}: the program is overridden twice", s.path);
            ensure!(
                s.user.is_some() || s.groups.is_some() || s.capabilities.is_some() || s.libraries.is_some() || s.ready_timeout_secs.is_some(),
                "[[key_service]] {}: no runtime setting is overridden",
                s.path
            );
            ensure!(
                s.user.is_none() || s.groups.as_ref().is_some_and(|groups| !groups.is_empty()),
                "[[key_service]] {}: a user override needs its primary group",
                s.path
            );
            ensure!(
                s.groups.as_ref().is_none_or(|groups| !groups.is_empty()),
                "[[key_service]] {}: groups must include a primary group",
                s.path
            );
            for name in s.user.iter().chain(s.groups.iter().flatten()) {
                ensure!(!name.is_empty() && !name.contains(char::is_whitespace), "[[key_service]] {}: {name:?} is not an account's name", s.path);
            }
            for name in s.capabilities.iter().flatten() {
                ensure!(capability(name).is_some(), "[[key_service]] {}: {name} is not a capability init knows", s.path);
            }
            ensure!(s.ready_timeout_secs != Some(0), "[[key_service]] {}: ready_timeout_secs must be positive", s.path);
        }
        for folder in &cfg.backup.data_skipped {
            let path = Path::new(folder);
            let plain = path.components().all(|c| matches!(c, std::path::Component::Normal(_)));
            ensure!(plain && !folder.is_empty(), "[backup] data_skipped: {folder} is not a path from the top of {DATA}");
        }
        if let Some(haptics) = &cfg.haptics {
            let file = &haptics.resonance;
            ensure!(android_file(file), "[haptics] resonance: {file} is not an absolute path");
            if let Some(period) = &haptics.period {
                ensure!(android_file(period), "[haptics] period: {period} is not an absolute path");
            }
            let Strength { lightest, strongest } = haptics.strength;
            ensure!(
                0.0 < lightest && lightest < strongest && strongest <= 1.0,
                "[haptics] strength: {lightest} and {strongest} are not shares rising from above 0 to at most 1"
            );
        }
        if let Some(logd) = &cfg.logd {
            for library in logd.program.iter().chain(&logd.event_tags).chain(&logd.libraries) {
                ensure!(android_file(library), "[logd]: {library} is not an absolute path to a file");
            }
        }
        for owners in &cfg.owners {
            for name in [&owners.user, &owners.group] {
                ensure!(!name.is_empty() && !name.contains(char::is_whitespace), "[[owners]] {name:?} is not an account's name");
            }
            ensure!(owners.mode <= 0o7777, "[[owners]] mode {:o} is not a file's mode", owners.mode);
            ensure!(!owners.paths.is_empty(), "[[owners]] for {}:{} names no file", owners.user, owners.group);
            for file in &owners.paths {
                ensure!(android_file(file), "[[owners]] paths: {file} is not an absolute path to a file");
            }
        }
        if let Some(stock) = &cfg.stock {
            let name = stock.package.rsplit('/').next().unwrap_or_default();
            ensure!(
                stock.package.starts_with("https://") && name.ends_with(".zip") && name.contains(&stock.version) && !stock.version.is_empty(),
                "[stock] package: {} is not an HTTPS address of the full package of {}",
                stock.package,
                stock.version
            );
            ensure!(
                stock.recovery.len() == 64 && stock.recovery.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "[stock] recovery: {} is not a SHA-256 in lowercase hex",
                stock.recovery
            );
        }
        for w in &cfg.boot.writes {
            ensure!(android_file(&w.path), "[boot] writes: {} is not an absolute path", w.path);
        }
        if let Some(wlan) = &cfg.wlan {
            ensure!((1..=180).contains(&wlan.interface_timeout_secs), "[wlan] interface_timeout_secs must be between 1 and 180");
            ensure!(wlan.probe.starts_with("http://"), "[wlan] probe: {} is not a plain HTTP address", wlan.probe);
            for file in &wlan.firmware {
                let name = Path::new(&file.name);
                let plain = name.components().all(|c| matches!(c, std::path::Component::Normal(_)));
                ensure!(plain && !file.name.is_empty(), "[wlan] firmware: {} is not a name from the top of the loader's folders", file.name);
                let path = Path::new(&file.path);
                match &file.partition {
                    Some(partition) => {
                        let plain = path.components().all(|c| matches!(c, std::path::Component::Normal(_)));
                        ensure!(
                            !partition.is_empty() && !partition.contains('/'),
                            "[wlan] firmware: {partition} is not a partition's name"
                        );
                        ensure!(plain && !file.path.is_empty(), "[wlan] firmware: {} is not a path from the top of {partition}", file.path);
                    }
                    None => ensure!(android_file(&file.path), "[wlan] firmware: {} is not an absolute path", file.path),
                }
            }
        }
        if let Some(update) = &cfg.update {
            ensure!(update.server.starts_with("https://"), "[update] server must use HTTPS");
        }
        let repo = &cfg.self_update.repository;
        let parts: Vec<_> = repo.split('/').collect();
        ensure!(
            parts.len() == 2 && parts.iter().all(|p| {
                !p.is_empty() && *p != "." && *p != ".."
                    && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            }),
            "[self_update] repository must be owner/repository"
        );
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_commands_sit_beside_the_recovery_service_binary() {
        let folder = |path: &str| Path::new(path).parent().map(Path::to_path_buf);
        for command in ramdisk::COMMANDS {
            assert_eq!(folder(command), folder(ramdisk::RECOVERY), "{command}");
        }
    }

    #[test]
    fn parses_minimal() {
        let cfg = DeviceConfig::parse("[device]\ncodename = \"nezha\"\n").unwrap();
        assert_eq!(cfg.device.codename, "nezha");
        assert!(cfg.device.ab);
        assert_eq!(cfg.device.os_version_prop, "ro.build.display.id");
        assert_eq!(cfg.modules.sources, default_module_sources());
        assert!(cfg.modules.load.is_empty());
        assert_eq!((cfg.firmware, cfg.wlan, cfg.update), (None, None, None), "a phone may have none of them");
        assert_eq!(cfg.logd, None, "a recovery's own logd usually has all it needs");
    }

    #[test]
    fn nezha_gives_its_logd_the_libraries_its_recovery_leaves_out() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/nezha.toml")).unwrap();
        let logd = cfg.logd.expect("the 17 Ultra's recovery leaves out what its logd loads");
        assert_eq!(logd.libraries, ["/mnt/system/system/lib64/libsysutils.so", "/mnt/system/system/lib64/libcap.so"]);
        let ishtar = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap();
        assert_eq!(ishtar.logd, None, "the 13 Ultra's recovery carries both");
    }

    #[test]
    fn ishtar_clicks_with_a_waveform_its_driver_keeps() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap();
        let haptics = cfg.haptics.expect("the 13 Ultra has a motor");
        assert_eq!((haptics.click, haptics.resonance.as_str()), (Some(0), "/sys/class/qcom-haptics/lra_frequency_hz"));
        assert_eq!(haptics.strength, Strength { lightest: 0.5, strongest: 1.0 });
    }

    #[test]
    fn a_click_is_kept_or_made_and_its_strengths_rise() {
        let with = |body: &str| DeviceConfig::parse(&format!("[device]\ncodename = \"x\"\n[haptics]\n{body}\n"));
        let (strength, resonance) = ("strength = { lightest = 0.25, strongest = 1.0 }", "resonance = \"/sys/class/qcom-haptics/lra_frequency_hz\"");
        assert!(with(&format!("{resonance}\n{strength}")).is_ok(), "a click made");
        assert!(with(&format!("click = 0\n{resonance}\n{strength}")).is_ok(), "a click kept");
        assert!(with(&format!("click = 0\n{strength}")).is_err(), "no motor's resonance to make the ticks at");
        assert!(with(&format!("resonance = \"sys/f\"\n{strength}")).is_err(), "a file named from nowhere");
        assert!(with(resonance).is_err(), "a click without its strengths");
        for (lightest, strongest) in [(0.0, 0.5), (0.5, 0.5), (0.5, 0.25), (0.25, 1.5)] {
            let s = format!("{resonance}\nstrength = {{ lightest = {lightest:?}, strongest = {strongest:?} }}");
            assert!(with(&s).is_err(), "{lightest} to {strongest} is refused");
        }
    }

    #[test]
    fn a_library_for_logd_is_an_absolute_path_to_a_file() {
        let with = |library: &str| DeviceConfig::parse(&format!("[device]\ncodename = \"x\"\n[logd]\nlibraries = [\"{library}\"]\n"));
        assert!(with("/mnt/system/system/lib64/libcap.so").is_ok());
        for bad in ["lib64/libcap.so", "/", "/mnt/system/../lib64/libcap.so", ""] {
            assert!(with(bad).is_err(), "{bad} is refused");
        }
    }

    #[test]
    fn files_handed_over_name_their_accounts_a_mode_and_absolute_paths() {
        let with = |body: &str| DeviceConfig::parse(&format!("[device]\ncodename = \"x\"\n[[owners]]\n{body}\n"));
        let ok = with("user = \"system\"\ngroup = \"system\"\nmode = 0o664\npaths = [\"/dev/xiaomi-touch\"]").unwrap();
        assert_eq!(ok.owners, [Owners { user: "system".into(), group: "system".into(), mode: 0o664, paths: vec!["/dev/xiaomi-touch".into()] }]);
        assert!(with("user = \"system\"\ngroup = \"system\"\nmode = 0o664\npaths = []").is_err(), "no file");
        assert!(with("user = \"sys tem\"\ngroup = \"system\"\nmode = 0o664\npaths = [\"/dev/a\"]").is_err());
        assert!(with("user = \"system\"\ngroup = \"system\"\nmode = 0o17777\npaths = [\"/dev/a\"]").is_err(), "not a file's mode");
        for bad in ["dev/a", "/", "/sys/../dev/a"] {
            assert!(with(&format!("user = \"system\"\ngroup = \"system\"\nmode = 0o664\npaths = [\"{bad}\"]")).is_err(), "{bad} is refused");
        }
        assert!(DeviceConfig::parse("[device]\ncodename = \"x\"\n").unwrap().owners.is_empty(), "a phone may need none");
    }

    #[test]
    fn parses_nezha() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/nezha.toml")).unwrap();
        assert_eq!(cfg.device.codename, "nezha");
        assert_eq!(cfg.device.os_version_prop, "ro.mi.os.version.incremental");
        let soc = cfg.device.soc.expect("nezha names its SoC");
        assert_eq!(soc.hans, "第五代骁龙®8至尊版移动平台");
        assert_eq!(soc.en, "Snapdragon® 8 Elite Gen 5 Mobile Platform");
        assert_eq!(cfg.display.width, 1200);
        assert_eq!(cfg.display.diagonal, Some(6.9));
        assert_eq!(cfg.modules.load, ["synaptics_tcm2"]);
        assert_eq!(
            cfg.touch.writes,
            [Write { path: "/sys/class/touch/touch_dev/enable_touch_raw".into(), value: "0".into() }],
            "its controller reports positions itself"
        );
        assert_eq!(cfg.firmware, Some(FirmwarePartition { partition: "modem".into(), processors: Vec::new() }));
        assert_eq!(cfg.partitions.mounted, ["persist"], "the secure world keeps its own files there");
        let [post_boot] = &cfg.services[..] else { panic!("one program: those that use the phone's keys are read from the phone's own partitions") };
        assert_eq!(post_boot.path, "/vendor/bin/sh");
        assert!(post_boot.oneshot, "the system's own settings for after start are made once");
        assert_eq!(post_boot.args, ["/vendor/bin/init.kernel.post_boot.sh"]);
        assert_eq!(post_boot.libraries, ["/system/lib64", "/vendor/lib64"], "it loads the recovery's own libraries first");
        let haptics = cfg.haptics.expect("the 17 Ultra has a motor");
        assert_eq!((haptics.click, haptics.resonance.as_str()), (None, "/sys/class/qcom-haptics/lra_frequency_hz"), "its click is made");
        assert_eq!(haptics.strength, Strength { lightest: 0.25, strongest: 0.75 }, "past three quarters the motor rattles");
        assert_eq!(cfg.backup.efs, ["modemst1", "modemst2", "fsg", "fsc", "persist"]);
        assert!(cfg.backup.data_skipped.contains(&"vendor/goodix".to_string()));
        assert!(cfg.wipe.logs.contains(&"/data/vendor/bsplog".to_string()));
    }

    #[test]
    fn a_program_runs_only_where_the_property_has_its_value() {
        let base = "[device]\ncodename = \"x\"\n[[service]]\npath = \"/odm/bin/a\"\n";
        let only = DeviceConfig::parse(&format!("{base}when = {{ property = \"ro.sku\", value = \"p\" }}\n")).unwrap();
        let always = DeviceConfig::parse(base).unwrap();
        let props = |v: Option<&str>| -> HashMap<String, String> { v.map(|v| ("ro.sku".to_string(), v.to_string())).into_iter().collect() };
        for (value, runs) in [(Some("p"), true), (Some("q"), false), (None, false)] {
            assert_eq!(only.services[0].runs_on(&props(value)), runs, "with ro.sku {value:?}");
            assert!(always.services[0].runs_on(&props(value)));
        }
    }

    #[test]
    fn a_program_run_once_waits_for_nothing_and_registers_nothing() {
        let base = "[device]\ncodename = \"x\"\n[[service]]\npath = \"/vendor/bin/sh\"\nargs = [\"/vendor/bin/a.sh\"]\noneshot = true\n";
        let once = DeviceConfig::parse(base).unwrap();
        assert!(once.services[0].oneshot);
        assert_eq!(once.services[0].args, ["/vendor/bin/a.sh"]);
        assert!(DeviceConfig::parse(&format!("{base}ready_property = \"vendor.a\"\n")).is_err());
        assert!(DeviceConfig::parse(&format!("{base}ready_service = \"a.IA/default\"\n")).is_err());
        assert!(DeviceConfig::parse(&format!("{base}registers = [\"a.IB/default\"]\n")).is_err());
        let kept = DeviceConfig::parse("[device]\ncodename = \"x\"\n[[service]]\npath = \"/vendor/bin/a\"\n").unwrap();
        assert!(!kept.services[0].oneshot && kept.services[0].args.is_empty(), "a program is kept running unless it says otherwise");
    }

    #[test]
    fn a_program_runs_as_its_user_in_its_groups_keeping_named_capabilities() {
        let base = "[device]\ncodename = \"x\"\n[[service]]\npath = \"/odm/bin/a\"\n";
        let root = DeviceConfig::parse(base).unwrap();
        let s = &root.services[0];
        assert_eq!((s.user.as_ref(), s.groups.len(), s.capabilities.len()), (None, 0, 0), "root, as init runs one that names no user");
        let named = DeviceConfig::parse(&format!("{base}user = \"system\"\ngroups = [\"system\", \"drmrpc\"]\ncapabilities = [\"WAKE_ALARM\"]\n")).unwrap();
        let s = &named.services[0];
        assert_eq!((s.user.as_deref(), &s.groups[..], &s.capabilities[..]), (Some("system"), &["system".to_string(), "drmrpc".to_string()][..], &["WAKE_ALARM".to_string()][..]));
        assert!(DeviceConfig::parse(&format!("{base}user = \"system\"\n")).is_err(), "a user without its group");
        assert!(DeviceConfig::parse(&format!("{base}user = \"system\"\ngroups = [\"system\"]\ncapabilities = [\"WAKE\"]\n")).is_err(), "no such capability");
        assert!(DeviceConfig::parse(&format!("{base}user = \"sys tem\"\ngroups = [\"system\"]\n")).is_err());
        assert_eq!(
            [capability("CHOWN"), capability("SETPCAP"), capability("WAKE_ALARM"), capability("BLOCK_SUSPEND"), capability("CHECKPOINT_RESTORE"), capability("CAP_CHOWN")],
            [Some(0), Some(8), Some(35), Some(36), Some(40), None],
            "numbered as the kernel numbers them, named as init names them"
        );
    }

    #[test]
    fn each_phones_programs_run_as_their_init_scripts_run_them() {
        let nezha = DeviceConfig::parse(include_str!("../../../devices/nezha.toml")).unwrap();
        let ishtar = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap();
        for s in nezha.services.iter().chain(&ishtar.services) {
            assert!(s.user.is_some(), "{} names the user its init script does", s.path);
        }
        let find = |cfg: &DeviceConfig, path: &str| cfg.services.iter().find(|s| s.path == path).cloned().expect("listed");
        let post_boot = find(&nezha, "/vendor/bin/sh");
        assert_eq!((post_boot.user.as_deref(), &post_boot.groups[..]), (Some("root"), &["root", "system", "wakelock", "graphics"].map(str::to_string)[..]));
        let touch = find(&ishtar, "/odm/bin/touch_report");
        assert_eq!((touch.user.as_deref(), &touch.capabilities[..]), (Some("system"), &["SYS_NICE".to_string()][..]));
    }

    #[test]
    fn each_phone_names_the_stock_build_its_recovery_is_made_on() {
        for (text, version) in [
            (include_str!("../../../devices/nezha.toml"), "OS4.0.4.0.XPACNXM"),
            (include_str!("../../../devices/ishtar.toml"), "OS3.0.308.0.WMACNXM"),
            (include_str!("../../../devices/pudding.toml"), "OS4.0.4.0.XPCCNXM"),
            (include_str!("../../../devices/pandora.toml"), "OS4.0.4.0.XBLCNXM"),
            (include_str!("../../../devices/popsicle.toml"), "OS4.0.4.0.XPBCNXM"),
            (include_str!("../../../devices/myron.toml"), "OS4.0.4.0.XPMCNXM"),
            (include_str!("../../../devices/songyuan.toml"), "OS4.0.4.0.XGNCNXM"),
            (include_str!("../../../devices/athens.toml"), "OS4.0.4.0.XPICNXM"),
            (include_str!("../../../devices/fuxi.toml"), "OS3.0.309.0.WMCCNXM"),
            (include_str!("../../../devices/nuwa.toml"), "OS3.0.312.0.WMBCNXM"),
            (include_str!("../../../devices/houji.toml"), "OS3.0.307.0.WNCCNXM"),
            (include_str!("../../../devices/shennong.toml"), "OS3.0.309.0.WNBCNXM"),
            (include_str!("../../../devices/aurora.toml"), "OS3.0.308.0.WNACNXM"),
            (include_str!("../../../devices/dada.toml"), "OS3.0.307.0.WOCCNXM"),
            (include_str!("../../../devices/haotian.toml"), "OS3.0.309.0.WOBCNXM"),
            (include_str!("../../../devices/xuanyuan.toml"), "OS3.0.314.0.WOACNXM"),
            (include_str!("../../../devices/byron.toml"), "OS3.0.310.0.WAFCNXM"),
            (include_str!("../../../devices/zorn.toml"), "OS3.0.309.0.WOKCNXM"),
            (include_str!("../../../devices/miro.toml"), "OS3.0.305.0.WOMCNXM"),
            (include_str!("../../../devices/annibale.toml"), "OS3.0.307.0.WPKCNXM"),
            (include_str!("../../../devices/warsaw.toml"), "OS3.0.309.0.WHPCNXM"),
        ] {
            let stock = DeviceConfig::parse(text).unwrap().stock.expect("a stock build to build on");
            assert_eq!(stock.version, version);
            assert!(stock.package.ends_with(".zip") && stock.package.contains(&format!("/{version}/")), "{}", stock.package);
        }
    }

    #[test]
    fn a_stock_build_is_a_full_package_over_https_and_a_sha_256() {
        let ok = "[device]\ncodename = \"x\"\n[stock]\nversion = \"OS1.0.1.0.XXXCNXM\"\npackage = \"https://d.example/OS1.0.1.0.XXXCNXM/x-ota_full-OS1.0.1.0.XXXCNXM-user-16.0-0123456789.zip\"\n";
        let hash = "faa425b10231a0cfe2d74ff34f344f032ee2d891ea5e9420bf4e67cd86d622a7";
        assert!(DeviceConfig::parse(&format!("{ok}recovery = \"{hash}\"\n")).is_ok());
        assert!(DeviceConfig::parse(&format!("{ok}recovery = \"{}\"\n", hash.to_uppercase())).is_err(), "in lowercase");
        assert!(DeviceConfig::parse(&format!("{ok}recovery = \"{}\"\n", &hash[1..])).is_err(), "too short");
        let plain = ok.replace("https://", "http://");
        assert!(DeviceConfig::parse(&format!("{plain}recovery = \"{hash}\"\n")).is_err(), "over plain HTTP");
        let other = ok.replace("version = \"OS1.0.1.0", "version = \"OS1.0.2.0");
        assert!(DeviceConfig::parse(&format!("{other}recovery = \"{hash}\"\n")).is_err(), "the package of another build");
        assert_eq!(DeviceConfig::parse("[device]\ncodename = \"x\"\n").unwrap().stock, None);
    }

    #[test]
    fn the_firmware_partition_is_named_plainly() {
        let base = "[device]\ncodename = \"x\"\n[firmware]\n";
        assert!(DeviceConfig::parse(&format!("{base}partition = \"modem\"\n")).is_ok());
        assert!(DeviceConfig::parse(&format!("{base}partition = \"by-name/modem\"\n")).is_err());
        assert!(DeviceConfig::parse(&format!("{base}partition = \"\"\n")).is_err());
    }

    #[test]
    fn a_partition_mounted_as_the_phone_mounts_it_is_named_plainly() {
        let with = |name: &str| DeviceConfig::parse(&format!("[device]\ncodename = \"x\"\n[partitions]\nmounted = [\"{name}\"]\n"));
        assert_eq!(with("persist").unwrap().partitions.mounted, ["persist"]);
        assert!(with("by-name/persist").is_err());
        assert!(with("").is_err());
        assert!(DeviceConfig::parse("[device]\ncodename = \"x\"\n").unwrap().partitions.mounted.is_empty(), "a phone may need none");
    }

    #[test]
    fn parses_ishtar() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap();
        assert_eq!(cfg.device.codename, "ishtar");
        assert_eq!((cfg.display.width, cfg.display.height, cfg.display.density), (1440, 3200, 560));
        assert_eq!(cfg.modules.load, ["fts_touch_spi"]);
        assert!(cfg.touch.writes.is_empty(), "its own touch processing runs");
        let [touch_owners] = &cfg.owners[..] else { panic!("one run of the touch layer's files") };
        assert_eq!((touch_owners.user.as_str(), touch_owners.group.as_str(), touch_owners.mode), ("system", "system", 0o664));
        assert!(
            touch_owners.paths.iter().any(|p| p == "/dev/xiaomi-touch"),
            "the touch processing, run as system, opens the touch layer's node"
        );
        assert!(cfg.firmware.is_none(), "its recovery mounts the modem partition itself");
        let paths: Vec<&str> = cfg.services.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(paths, ["/odm/bin/touch_report", "/odm/bin/touchsensor"], "the touch processing: the programs that use the phone's keys are read from the phone's own partitions");
        assert_eq!(cfg.services[1].libraries, ["/odm/lib64", "/system/lib64"]);
        for s in &cfg.services {
            assert_eq!((s.ready_property.as_ref(), s.ready_service.as_ref(), s.ready_hardware_service.as_ref()), (None, None, None), "the touch programs are ready as soon as they run");
        }
        assert_eq!(cfg.backup.efs, ["modemst1", "modemst2", "fsg", "fsc", "persist"]);
        assert!(cfg.backup.data_skipped.contains(&"vendor/tzstorage".to_string()));
    }

    #[test]
    fn the_phone_is_read_from_a_configuration_this_build_cannot_read_whole() {
        assert_eq!(codename(include_str!("../../../devices/ishtar.toml")).unwrap(), "ishtar");
        let later = "[device]\ncodename = \"x\"\nab = \"no longer a switch\"\n[display]\nwidth = \"wide\"\n[aurora]\nnew = 1\n";
        assert!(DeviceConfig::parse(later).is_err());
        assert_eq!(codename(later).unwrap(), "x");
        assert!(codename("[display]\nwidth = 1440\n").is_err(), "a configuration that names no phone");
    }

    #[test]
    fn what_a_backup_takes_in_is_named_plainly() {
        let base = "[device]\ncodename = \"x\"\n";
        assert!(DeviceConfig::parse(&format!("{base}[backup]\nefs = [\"by-name/fsg\"]\n")).is_err());
        assert!(DeviceConfig::parse(&format!("{base}[backup]\ndata_skipped = [\"/data/vendor\"]\n")).is_err());
        assert!(DeviceConfig::parse(&format!("{base}[backup]\ndata_skipped = [\"vendor/../system\"]\n")).is_err());
        assert!(DeviceConfig::parse(&format!("{base}[backup]\ndata_skipped = [\"vendor_de/*/fpdata\"]\n")).is_ok());
    }

    #[test]
    fn the_phones_own_logs_are_folders_inside_the_data_partition() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap();
        assert!(cfg.wipe.logs.contains(&"/data/vendor/diag".to_string()));
        assert!(DeviceConfig::parse("[device]\ncodename = \"x\"\n").unwrap().wipe.logs.is_empty(), "a phone may have none");
        for bad in ["/data", "/data/", "/metadata/logs", "data/log", "/data/../system"] {
            let text = format!("[device]\ncodename = \"x\"\n[wipe]\nlogs = [\"{bad}\"]\n");
            assert!(DeviceConfig::parse(&text).is_err(), "{bad} is refused");
        }
    }

    #[test]
    fn ishtar_brings_its_wlan_up_from_its_own_partitions() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap();
        let wlan = cfg.wlan.expect("the 13 Ultra's WLAN is described");
        assert_eq!(wlan.modules, ["qca_cld3_kiwi_v2"]);
        assert_eq!(wlan.writes, [Write { path: "/sys/kernel/cnss/fs_ready".into(), value: "1".into() }]);
        assert_eq!(wlan.firmware[0].partition, None);
        assert_eq!(wlan.firmware[1].partition.as_deref(), Some("persist"));
        assert_eq!(wlan.firmware[1].path, "kiwi_v2/wlan_mac.bin");
        assert_eq!(wlan.interface, "wlan0");
        assert_eq!(wlan.service, "android.hardware.wifi.supplicant.ISupplicant/default");
        assert_eq!(wlan.probe, "http://connect.rom.miui.com/generate_204");
        assert_eq!(cfg.update.expect("its update server is known").server, "https://update.miui.com/updates/miotaV3.php");
    }

    #[test]
    fn nezha_brings_its_wlan_up_from_its_own_partitions() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/nezha.toml")).unwrap();
        assert!(cfg.modules.sources.iter().any(|s| s == "system_dlkm"), "the kernel's own modules are a source");
        let wlan = cfg.wlan.expect("the 17 Ultra's WLAN is described");
        assert_eq!(wlan.modules, ["rfkill", "qca_cld3_peach_v2"]);
        assert_eq!(wlan.writes, [Write { path: "/sys/kernel/cnss/fs_ready".into(), value: "1".into() }]);
        assert!(wlan.firmware.is_empty(), "the vendor's own links reach its settings and persist's MAC address");
        assert_eq!(wlan.libraries, ["/system/lib64", "/vendor/lib64"], "the recovery's own libraries come first");
        assert_eq!(wlan.probe, "http://connect.rom.miui.com/generate_204", "as the stock system asks it");
        assert_eq!(cfg.update.expect("its update server is known").server, "https://update.miui.com/updates/miotaV3.php");
    }

    #[test]
    fn a_wlan_is_probed_over_plain_http() {
        let base = "[device]\ncodename = \"x\"\n[wlan]\nmodules = []\ninterface = \"wlan0\"\nsupplicant = \"/s\"\nservice = \"a/b\"\n";
        assert!(DeviceConfig::parse(&format!("{base}probe = \"http://connect.rom.miui.com/generate_204\"\n")).is_ok());
        assert!(DeviceConfig::parse(&format!("{base}probe = \"https://connect.rom.miui.com/generate_204\"\n")).is_err(), "a login cannot answer in its stead");
        assert!(DeviceConfig::parse(base).is_err(), "a WLAN says how it is probed");
    }

    #[test]
    fn firmware_is_named_from_the_loaders_folders_and_found_plainly() {
        let base = "[device]\ncodename = \"x\"\n[wlan]\nmodules = []\ninterface = \"wlan0\"\nsupplicant = \"/s\"\nservice = \"a/b\"\nprobe = \"http://p/\"\n";
        let with = |file: &str| DeviceConfig::parse(&format!("{base}firmware = [{file}]\n"));
        assert!(with("{ name = \"wlan/a.ini\", path = \"/vendor/etc/a.ini\" }").is_ok());
        assert!(with("{ name = \"wlan/mac.bin\", partition = \"persist\", path = \"kiwi/mac.bin\" }").is_ok());
        assert!(with("{ name = \"/etc/firmware/a.ini\", path = \"/vendor/etc/a.ini\" }").is_err());
        assert!(with("{ name = \"../a.ini\", path = \"/vendor/etc/a.ini\" }").is_err());
        assert!(with("{ name = \"a.ini\", path = \"vendor/etc/a.ini\" }").is_err());
        assert!(with("{ name = \"mac.bin\", partition = \"persist\", path = \"/kiwi/mac.bin\" }").is_err());
        assert!(with("{ name = \"mac.bin\", partition = \"by-name/persist\", path = \"mac.bin\" }").is_err());
    }

    #[test]
    fn services_use_the_partitions_they_run_from() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap();
        let [report, sensor] = &cfg.services[..] else { panic!("ishtar keeps its two touch programs running") };
        assert!(report.uses(Path::new("/odm")));
        assert!(sensor.uses(Path::new("/odm")));
        assert!(!report.uses(Path::new("/odm_dlkm")), "a longer name is another partition");
        assert!(!sensor.uses(Path::new("/mnt/system")), "its /system/lib64 is the recovery's own");
        assert!(!report.uses(Path::new("/vendor")));
        let nezha = DeviceConfig::parse(include_str!("../../../devices/nezha.toml")).unwrap();
        assert!(nezha.services[0].uses(Path::new("/vendor")), "its shell and its libraries are the vendor partition's");
    }

    #[test]
    fn service_readiness_requires_the_promised_property_value() {
        let cfg = DeviceConfig::parse(
            "[device]\ncodename = \"x\"\n[[service]]\npath = \"/vendor/bin/qseecomd\"\n\
             ready_property = \"vendor.sys.listeners.registered\"\nready_property_value = \"true\"\n",
        ).unwrap();
        let s = &cfg.services[0];
        for value in [None, Some(""), Some("false"), Some("0"), Some("1")] {
            assert!(!s.property_ready(value), "{value:?} does not promise registered listeners");
        }
        assert!(s.property_ready(Some("true")));
        assert_eq!(s.ready_timeout(), std::time::Duration::from_secs(20));
    }

    #[test]
    fn service_readiness_keeps_legacy_nonempty_signals() {
        let cfg = DeviceConfig::parse(
            "[device]\ncodename = \"x\"\n[[service]]\npath = \"/vendor/bin/a\"\nready_property = \"vendor.a\"\n",
        ).unwrap();
        let s = &cfg.services[0];
        assert!(!s.property_ready(None));
        assert!(!s.property_ready(Some("")));
        assert!(s.property_ready(Some("registered")));
    }

    #[test]
    fn service_readiness_rejects_an_orphan_value_and_zero_timeout() {
        let base = "[device]\ncodename = \"x\"\n[[service]]\npath = \"/vendor/bin/a\"\n";
        assert!(DeviceConfig::parse(&format!("{base}ready_property_value = \"true\"\n")).is_err());
        assert!(DeviceConfig::parse(&format!("{base}ready_timeout_secs = 0\n")).is_err());
    }

    #[test]
    fn key_service_settings_keep_the_discovered_interface_and_arguments() {
        let cfg = DeviceConfig::parse(
            "[device]\ncodename = \"x\"\n[[service]]\npath = \"/odm/bin/hw/se\"\n\
             args = [\"--device\", \"eSE1\"]\nuser = \"system\"\ngroups = [\"nfc\", \"system\"]\n\
             libraries = [\"/vendor/lib64\"]\nready_service = \"android.hardware.secure_element.ISecureElement/eSE1\"\n\
             registers = [\"vendor.example.IElement/default\"]\n\
             [[key_service]]\npath = \"/odm/bin/hw/se\"\nuser = \"root\"\ngroups = [\"nfc\", \"root\"]\nready_timeout_secs = 45\n",
        ).unwrap();
        let mut s = cfg.services[0].clone();
        let original = s.clone();
        assert!(cfg.key_services[0].apply(&mut s));
        assert_eq!(s.user.as_deref(), Some("root"));
        assert_eq!(s.groups, ["nfc", "root"]);
        assert_eq!(s.ready_timeout(), std::time::Duration::from_secs(45));
        assert_eq!(s.args, original.args);
        assert_eq!(s.libraries, original.libraries);
        assert_eq!(s.ready_service, original.ready_service);
        assert_eq!(s.registers, original.registers);
        let mut other = original.clone();
        other.path = "/odm/bin/hw/other".into();
        let before = other.clone();
        assert!(!cfg.key_services[0].apply(&mut other));
        assert_eq!(other, before);
    }

    #[test]
    fn key_service_settings_validate_paths_credentials_and_capabilities() {
        let base = "[device]\ncodename = \"x\"\n[[key_service]]\n";
        for path in ["relative/se", "/odm/../vendor/se", "/odm//se", "/odm/./se", "/"] {
            assert!(DeviceConfig::parse(&format!("{base}path = \"{path}\"\nready_timeout_secs = 45\n")).is_err());
        }
        let named = format!("{base}path = \"/odm/bin/hw/se\"\n");
        for settings in [
            "",
            "user = \"root\"\n",
            "groups = []\n",
            "user = \"\"\ngroups = [\"root\"]\n",
            "groups = [\"bad group\"]\n",
            "capabilities = [\"WAKE\"]\n",
            "ready_timeout_secs = 0\n",
        ] {
            assert!(DeviceConfig::parse(&format!("{named}{settings}")).is_err(), "{settings:?}");
        }
        let twice = format!("{named}ready_timeout_secs = 45\n[[key_service]]\npath = \"/odm/bin/hw/se\"\nready_timeout_secs = 30\n");
        assert!(DeviceConfig::parse(&twice).is_err());
    }

    #[test]
    fn key_service_settings_can_replace_libraries_and_clear_capabilities() {
        let cfg = DeviceConfig::parse(
            "[device]\ncodename = \"x\"\n[[service]]\npath = \"/vendor/bin/a\"\ncapabilities = [\"WAKE_ALARM\"]\n\
             [[key_service]]\npath = \"/vendor/bin/a\"\ncapabilities = []\nlibraries = [\"/dev/compat/lib64\"]\n",
        ).unwrap();
        let mut s = cfg.services[0].clone();
        cfg.key_services[0].apply(&mut s);
        assert!(s.capabilities.is_empty());
        assert_eq!(s.libraries, ["/dev/compat/lib64"]);
    }

    #[test]
    fn key_service_rmx5010_matches_the_working_recovery_credentials() {
        let cfg: DeviceConfig = toml::from_str(include_str!("../../../devices/rmx5010.toml")).unwrap();
        assert_eq!(cfg.device.codename, "rmx5010");
        let [element, weaver] = &cfg.key_services[..] else { panic!("the two recovery-specific runtimes") };
        assert_eq!(element.path, "/odm/bin/hw/android.hardware.secure_element-service.qti");
        assert_eq!(element.user.as_deref(), Some("root"));
        assert_eq!(element.groups.as_ref().unwrap(), &["nfc", "root"]);
        assert_eq!(weaver.path, "/odm/bin/hw/android.hardware.weaver-service.nxp");
        assert_eq!(weaver.user.as_deref(), Some("root"));
        assert_eq!(weaver.groups.as_ref().unwrap(), &["root", "drmrpc"]);
        assert_eq!(weaver.capabilities.as_ref().unwrap(), &["WAKE_ALARM"]);
    }

    #[test]
    fn rmx5010_uses_hardware_identity_and_real_efs_partitions() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/rmx5010.toml")).unwrap();
        assert!(!cfg.device.model_from_system);
        assert_eq!(cfg.device.model, "realme GT7 Pro");
        assert_eq!(cfg.backup.efs, ["modemst1", "modemst2", "oplusstanvbk_a", "oplusstanvbk_b", "oplusdycnvbk", "persist"]);
        assert_eq!(cfg.firmware.unwrap().processors, ["3000000.remoteproc-adsp"]);
        assert_eq!(cfg.haptics.unwrap().period.as_deref(), Some("/sys/class/qcom-haptics/t_lra_us"));
        assert_eq!(cfg.wlan.unwrap().interface, "wlan0");
        assert!(cfg.logd.unwrap().program.is_some());
        assert!(!cfg.self_update.enabled, "no RMX5010 release repository has been published");
    }

    #[test]
    fn rmx5010_disarms_the_phoenix_watchdog_at_start_and_not_through_super() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/rmx5010.toml")).unwrap();
        assert_eq!(cfg.boot.writes, [Write { path: "/proc/phoenix".into(), value: "SET_BOOTSTAGE@ANDROID_BOOT_COMPLETED".into() }]);
        assert!(
            cfg.services.iter().all(|s| !s.args.iter().any(|a| a.contains("/proc/phoenix"))),
            "a program from the vendor partition runs only once super is mounted"
        );
    }

    #[test]
    fn boot_writes_default_to_none_and_need_absolute_paths() {
        let base = "[device]\ncodename = \"x\"\n";
        assert!(DeviceConfig::parse(base).unwrap().boot.writes.is_empty());
        assert!(DeviceConfig::parse(&format!("{base}[boot]\nwrites = [{{ path = \"proc/phoenix\", value = \"x\" }}]\n")).is_err());
        assert!(DeviceConfig::parse(&format!("{base}[boot]\nwrites = [{{ path = \"/proc/../x\", value = \"x\" }}]\n")).is_err());
    }

    #[test]
    fn update_sources_are_explicit_and_defaults_keep_the_original_protocol() {
        let base = "[device]\ncodename = \"x\"\n";
        let miui = DeviceConfig::parse(&format!("{base}[update]\nserver = \"https://update.example/query\"\n")).unwrap();
        assert_eq!(miui.update.unwrap().protocol, UpdateProtocol::Miui);
        let manifest = DeviceConfig::parse(&format!("{base}[update]\nserver = \"https://updates.example/rmx5010.json\"\nprotocol = \"manifest\"\n")).unwrap();
        assert_eq!(manifest.update.unwrap().protocol, UpdateProtocol::Manifest);
        for body in [
            "[update]\nserver = \"http://updates.example/manifest.json\"",
            "[self_update]\nrepository = \"owner/repo/other\"",
            "[self_update]\nrepository = \"../repo\"",
            "[self_update]\nrepository = \"owner/repo?query\"",
            "[firmware]\npartition = \"modem\"\nprocessors = [\"../state\"]",
            "[logd]\nprogram = \"relative/logd\"\nlibraries = []",
            "[haptics]\nresonance = \"/sys/frequency\"\nperiod = \"relative/period\"\nstrength = {lightest = 0.25, strongest = 0.75}",
        ] {
            assert!(DeviceConfig::parse(&format!("{base}{body}\n")).is_err(), "{body}");
        }
    }
}
