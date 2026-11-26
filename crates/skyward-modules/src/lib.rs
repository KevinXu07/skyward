use anyhow::{anyhow, bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub mod modprobe;

/// Where a module source's files are in the recovery: the vendor_boot
/// ramdisk's modules under /lib/modules, the vendor_dlkm and vendor
/// partitions where they are mounted, and the kernel's own modules in
/// system_dlkm, which a phone maker keeps in one folder, wherever it
/// lays that folder out.
pub fn source_dir(source: &str) -> Result<PathBuf> {
    Ok(match source {
        "vendor_boot" => PathBuf::from("/lib/modules"),
        "vendor_dlkm" => PathBuf::from("/vendor_dlkm/lib/modules"),
        "vendor" => PathBuf::from("/vendor/lib/modules"),
        "system_dlkm" => {
            // The plain layout a partition of its own gives, or the
            // flattened one, whichever the phone keeps.
            let plain = Path::new("/system_dlkm/lib/modules");
            let flat = Path::new("/system_dlkm/flatten/lib/modules");
            if plain.is_dir() { plain.to_path_buf() } else { flat.to_path_buf() }
        }
        _ => bail!("unknown module source {source:?}"),
    })
}

/// Load `names` (module names without `.ko`) with their dependencies: the
/// dependency graph of every source is read and the graphs merged, for a
/// phone that splits its modules over partitions splits their dependencies
/// over them too. Each module comes from the first of `dirs` that holds it;
/// a module the kernel already has counts as loaded. Returns the files
/// loaded, dependencies first.
pub fn load(dirs: &[PathBuf], names: &[String]) -> Result<Vec<PathBuf>> {
    let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for dir in dirs {
        if let Ok(graph) = parse_dep(dir) {
            for (m, ds) in graph.deps {
                deps.entry(m).or_default().extend(ds);
            }
        }
    }
    let mut order = Vec::new();
    let mut seen = BTreeSet::new();
    for name in names {
        visit(&format!("{name}.ko"), &deps, &mut seen, &mut order);
    }
    let mut loaded = Vec::new();
    for m in &order {
        let path = dirs
            .iter()
            .find(|d| d.join(m).is_file())
            .map(|d| d.join(m))
            .ok_or_else(|| anyhow!("{m} is in none of {dirs:?}"))?;
        if let Err(e) = insmod(&path, "") {
            // A phone maker that builds one firmware for a family of phones
            // lists the modules of every member of the family, and a module
            // whose hardware a phone lacks says so as the kernel's no
            // device, or, when it asks for what the phone's build of the
            // kernel does not carry, as no such thing: passed over, as the
            // stock system that loads the same list passes over them.
            let reason = e.root_cause().downcast_ref::<std::io::Error>();
            let tolerated = reason.is_some_and(|r| matches!(
                r.raw_os_error(),
                Some(19) | Some(2) | Some(22) // ENODEV, ENOENT, EINVAL
            ));
            if !tolerated {
                return Err(e);
            }
            continue;
        }
        loaded.push(path);
    }
    Ok(loaded)
}

/// Topologically ordered load list over the merged graph: `m` and, before
/// it, its transitive dependencies, each once.
fn visit(m: &str, deps: &BTreeMap<String, Vec<String>>, seen: &mut BTreeSet<String>, order: &mut Vec<String>) {
    if !seen.insert(m.to_string()) {
        return;
    }
    if let Some(ds) = deps.get(m) {
        for d in ds {
            visit(d, deps, seen, order);
        }
    }
    order.push(m.to_string());
}

/// A `modules.dep` graph: each module file mapped to the module files it
/// depends on. Keys and values are reduced to bare file names so the graph is
/// independent of where the modules were sourced from (GKI devices keep them
/// in several places: vendor_boot ramdisk, vendor_dlkm, vendor).
#[derive(Debug, Default)]
pub struct ModuleGraph {
    pub base: PathBuf,
    pub deps: BTreeMap<String, Vec<String>>,
}

pub fn parse_dep(base: impl AsRef<Path>) -> Result<ModuleGraph> {
    let base = base.as_ref().to_path_buf();
    let dep_path = base.join("modules.dep");
    let text = fs::read_to_string(&dep_path)
        .with_context(|| format!("read {}", dep_path.display()))?;
    let mut deps = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let name = basename(lhs.trim());
        let ds = rhs.split_whitespace().map(basename).collect();
        deps.insert(name, ds);
    }
    Ok(ModuleGraph { base, deps })
}

fn basename(p: &str) -> String {
    Path::new(p)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.to_string())
}

impl ModuleGraph {
    /// Topologically ordered load list. With an empty `requested`, every module
    /// in the graph is scheduled; otherwise only the requested modules and
    /// their transitive dependencies, dependencies first.
    pub fn load_order(&self, requested: &[String]) -> Vec<String> {
        let mut order = Vec::new();
        let mut seen = BTreeSet::new();
        let list: Vec<String> = if requested.is_empty() {
            self.deps.keys().cloned().collect()
        } else {
            requested.to_vec()
        };
        for m in list {
            self.visit(&m, &mut seen, &mut order);
        }
        order
    }

    fn visit(&self, m: &str, seen: &mut BTreeSet<String>, order: &mut Vec<String>) {
        if !seen.insert(m.to_string()) {
            return;
        }
        if let Some(ds) = self.deps.get(m) {
            for d in ds {
                self.visit(d, seen, order);
            }
        }
        order.push(m.to_string());
    }

    pub fn resolve_path(&self, module: &str) -> Option<PathBuf> {
        let direct = self.base.join(module);
        if direct.exists() {
            return Some(direct);
        }
        find_file(&self.base, module)
    }
}

fn find_file(dir: &Path, name: &str) -> Option<PathBuf> {
    let rd = fs::read_dir(dir).ok()?;
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            if let Some(f) = find_file(&p, name) {
                return Some(f);
            }
        } else if p.file_name().map(|s| s == name).unwrap_or(false) {
            return Some(p);
        }
    }
    None
}

/// Hand the open module `file` to the kernel with the settings `params`.
#[cfg(target_os = "android")]
fn finit_module(file: &fs::File, params: &str) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let params = std::ffi::CString::new(params).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let rc = unsafe { libc::syscall(libc::SYS_finit_module, file.as_raw_fd(), params.as_ptr(), 0 as libc::c_int) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn finit_module(_file: &fs::File, _params: &str) -> std::io::Result<()> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "modules are loaded only on the phone"))
}

pub fn insmod(path: impl AsRef<Path>, params: &str) -> Result<()> {
    let path = path.as_ref();
    let f = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    match finit_module(&f, params) {
        Ok(()) => Ok(()),
        // Already loaded is success for our purposes.
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        Err(e) => Err(e).with_context(|| format!("finit_module {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_dependencies_first() {
        let mut deps = BTreeMap::new();
        deps.insert("a.ko".to_string(), vec!["b.ko".to_string()]);
        deps.insert("b.ko".to_string(), vec!["c.ko".to_string()]);
        deps.insert("c.ko".to_string(), vec![]);
        let g = ModuleGraph { base: PathBuf::new(), deps };
        let order = g.load_order(&["a.ko".to_string()]);
        assert_eq!(order, vec!["c.ko", "b.ko", "a.ko"]);
    }

    #[test]
    fn strips_paths_to_basenames() {
        assert_eq!(basename("kernel/drivers/foo/bar.ko"), "bar.ko");
    }
}
