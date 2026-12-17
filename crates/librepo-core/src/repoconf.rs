// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Repo configuration (*.repo) handling.
//!
//! Includes a minimal GKeyFile-compatible implementation (GLib keyfile
//! semantics: `[group]` sections, case-insensitive keys, `#`/`;` comments,
//! multiline continuation preprocessing).

use std::cell::RefCell;
use std::rc::Rc;

use crate::checksum::{LrError, LrResult};
use crate::rcodes::LrRc;

// ---------------------------------------------------------------------------
// KeyFile (subset of GLib GKeyFile semantics)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Entry {
    Comment(String),
    Pair { key: String, value: String },
}

#[derive(Debug, Clone)]
struct Group {
    name: String,
    entries: Vec<Entry>,
}

/// A GKeyFile-like data model with round-trip save support.
#[derive(Debug, Clone, Default)]
pub struct KeyFile {
    groups: Vec<Group>,
    /// Comments before the first group (GLib's "top comment").
    top_comments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum KeyFileError {
    GroupNotFound,
    KeyNotFound,
    Parse(String),
}

impl KeyFile {
    /// `g_key_file_load_from_data` with KEEP_COMMENTS.
    pub fn load_from_data(data: &str) -> Result<KeyFile, KeyFileError> {
        // Multiline continuation preprocessing
        let normalized: String = {
            let mut logical_lines: Vec<String> = Vec::new();
            for line in data.replace('\t', " ").split('\n') {
                if line.is_empty() {
                    continue;
                }
                if line.starts_with(' ') {
                    if let Some(last) = logical_lines.last_mut() {
                        let cont = line.trim_start();
                        if last.ends_with('=') {
                            last.push('\n');
                            last.push_str(cont);
                        } else {
                            last.push(';');
                            last.push_str(cont);
                        }
                        continue;
                    }
                }
                logical_lines.push(line.to_string());
            }
            logical_lines.join("\n")
        };

        let mut kf = KeyFile {
            groups: Vec::new(),
            top_comments: Vec::new(),
        };
        let mut cur: Option<usize> = None;

        for line in normalized.split('\n') {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('#') || trimmed.starts_with(';') {
                match cur {
                    Some(gi) => kf.groups[gi].entries.push(Entry::Comment(line.to_string())),
                    None => kf.top_comments.push(line.to_string()),
                }
                continue;
            }
            if trimmed.starts_with('[') {
                let end = match trimmed.find(']') {
                    Some(e) => e,
                    None => {
                        return Err(KeyFileError::Parse(format!(
                            "Key file contains line \"{}\" which is not valid",
                            line
                        )))
                    }
                };
                let name = trimmed[1..end].trim().to_string();
                if name.is_empty() || name.contains('[') {
                    return Err(KeyFileError::Parse(format!(
                        "Invalid group name \"{}\"",
                        name
                    )));
                }
                if kf.groups.iter().any(|g| g.name.eq_ignore_ascii_case(&name)) {
                    return Err(KeyFileError::Parse(format!(
                        "Key file contains group \"{}\" multiple times",
                        name
                    )));
                }
                kf.groups.push(Group {
                    name,
                    entries: Vec::new(),
                });
                cur = Some(kf.groups.len() - 1);
                continue;
            }
            let eq = match line.find('=') {
                Some(e) => e,
                None => {
                    return Err(KeyFileError::Parse(format!(
                        "Key file contains line \"{}\" which is not a key-value pair",
                        line
                    )))
                }
            };
            let gi = match cur {
                Some(gi) => gi,
                None => {
                    return Err(KeyFileError::Parse(
                        "Key file does not start with a group".to_string(),
                    ))
                }
            };
            let key = line[..eq].trim().to_ascii_lowercase();
            let value = line[eq + 1..].trim_matches('\n').to_string();
            // GLib: value keeps leading whitespace after '=', trailing
            // whitespace stripped (with the exception of newlines)
            let value = value.trim_end().to_string();
            if kf.groups[gi].entries.iter().any(|e| {
                matches!(e, Entry::Pair { key: k, .. } if k.eq_ignore_ascii_case(&key))
            }) {
                return Err(KeyFileError::Parse(format!(
                    "Key file contains key \"{}\" multiple times",
                    key
                )));
            }
            kf.groups[gi].entries.push(Entry::Pair { key, value });
        }
        Ok(kf)
    }

    fn group_idx(&self, group: &str) -> Option<usize> {
        self.groups
            .iter()
            .position(|g| g.name.eq_ignore_ascii_case(group))
    }

    fn entry(&self, group: &str, key: &str) -> Result<&str, KeyFileError> {
        let gi = self
            .group_idx(group)
            .ok_or(KeyFileError::GroupNotFound)?;
        let key_l = key.to_ascii_lowercase();
        self.groups[gi]
            .entries
            .iter()
            .find_map(|e| match e {
                Entry::Pair { key, value } if key.eq_ignore_ascii_case(&key_l) => Some(value),
                _ => None,
            })
            .map(|s| s.as_str())
            .ok_or(KeyFileError::KeyNotFound)
    }

    /// `g_key_file_get_string`.
    pub fn get_string(&self, group: &str, key: &str) -> Result<String, KeyFileError> {
        Ok(self.entry(group, key)?.to_string())
    }

    /// "1"/"yes"/"true" (lowercased) are TRUE; anything else FALSE.
    pub fn get_boolean(&self, group: &str, key: &str) -> Result<bool, KeyFileError> {
        let v = self.entry(group, key)?;
        Ok(matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "yes" | "true"
        ))
    }

    /// List split on " ,;" with stripping and trailing-empty removal.
    pub fn get_string_list(&self, group: &str, key: &str) -> Result<Vec<String>, KeyFileError> {
        let v = self.entry(group, key)?;
        let mut list: Vec<String> = v
            .split([' ', ',', ';'])
            .map(|s| s.trim().to_string())
            .collect();
        if list.len() == 1 && list[0].is_empty() {
            list.clear();
        } else if list.last().map(|s| s.is_empty()).unwrap_or(false) {
            list.pop();
        }
        Ok(list)
    }

    pub fn get_integer(&self, group: &str, key: &str) -> Result<i64, KeyFileError> {
        let v = self.entry(group, key)?;
        v.trim()
            .parse::<i64>()
            .map_err(|_| KeyFileError::Parse(format!("Value \"{}\" cannot be parsed as integer", v)))
    }

    pub fn get_double(&self, group: &str, key: &str) -> Result<f64, KeyFileError> {
        let v = self.entry(group, key)?;
        v.trim()
            .parse::<f64>()
            .map_err(|_| KeyFileError::Parse(format!("Value \"{}\" cannot be parsed as double", v)))
    }

    fn set_pair(&mut self, group: &str, key: &str, value: String) {
        let key_l = key.to_ascii_lowercase();
        let gi = match self.group_idx(group) {
            Some(gi) => gi,
            None => {
                self.groups.push(Group {
                    name: group.to_string(),
                    entries: Vec::new(),
                });
                self.groups.len() - 1
            }
        };
        for e in self.groups[gi].entries.iter_mut() {
            if let Entry::Pair { key: k, value: v } = e {
                if k.eq_ignore_ascii_case(&key_l) {
                    *v = value;
                    return;
                }
            }
        }
        self.groups[gi].entries.push(Entry::Pair { key: key_l, value });
    }

    /// Set a key.  Removing one is up to the caller.
    pub fn set_string(&mut self, group: &str, key: &str, value: &str) {
        self.set_pair(group, key, value.to_string());
    }

    pub fn set_boolean(&mut self, group: &str, key: &str, value: bool) {
        self.set_pair(group, key, if value { "true" } else { "false" }.into());
    }

    pub fn set_integer(&mut self, group: &str, key: &str, value: i64) {
        self.set_pair(group, key, value.to_string());
    }

    pub fn set_double(&mut self, group: &str, key: &str, value: f64) {
        self.set_pair(group, key, format!("{}", value));
    }

    pub fn set_string_list(&mut self, group: &str, key: &str, list: &[&str]) {
        self.set_pair(group, key, list.join(";"));
    }

    pub fn remove_key(&mut self, group: &str, key: &str) {
        let key_l = key.to_ascii_lowercase();
        if let Some(gi) = self.group_idx(group) {
            self.groups[gi]
                .entries
                .retain(|e| !matches!(e, Entry::Pair { key: k, .. } if k.eq_ignore_ascii_case(&key_l)));
        }
    }

    /// Has a group?
    pub fn has_group(&self, group: &str) -> bool {
        self.group_idx(group).is_some()
    }

    /// Like `g_key_file_to_data` (groups in order, comments kept).
    pub fn to_data(&self) -> String {
        let mut out = String::new();
        for c in &self.top_comments {
            out.push_str(c);
            out.push('\n');
        }
        for (i, g) in self.groups.iter().enumerate() {
            if i > 0 || !self.top_comments.is_empty() {
                out.push('\n');
            }
            out.push('[');
            out.push_str(&g.name);
            out.push_str("]\n");
            for e in &g.entries {
                match e {
                    Entry::Comment(c) => {
                        out.push_str(c);
                        out.push('\n');
                    }
                    Entry::Pair { key, value } => {
                        out.push_str(key);
                        out.push('=');
                        out.push_str(value);
                        out.push('\n');
                    }
                }
            }
        }
        out
    }

    fn group_names(&self) -> Vec<String> {
        self.groups.iter().map(|g| g.name.clone()).collect()
    }

    /// Public group listing (used by the fastestmirror cache pruning).
    pub fn group_names_pub(&self) -> Vec<String> {
        self.group_names()
    }

    /// Remove an entire group.
    pub fn remove_group_pub(&mut self, group: &str) {
        self.groups.retain(|g| !g.name.eq_ignore_ascii_case(group));
    }
}

// ---------------------------------------------------------------------------
// Value parsing helpers
// ---------------------------------------------------------------------------

/// Parse metadata_expire: number + optional single unit char s/m/h/d.
pub fn parse_metadata_expire(value: &str) -> LrResult<i64> {
    parse_unit_value(value, &['s', 'm', 'h', 'd'], &[1, 60, 3600, 86400], "metadata_expire")
        .map(|(v, _unit)| v)
}

/// Parse bandwidth: number + optional single unit char k/m/g.
pub fn parse_bandwidth(value: &str) -> LrResult<i64> {
    let (num, unit) = parse_unit_value(value, &['k', 'm', 'g'], &[1024, 1024 * 1024, 1024 * 1024 * 1024], "bandwidth")?;
    let _ = unit;
    Ok(num)
}

fn parse_unit_value(
    value: &str,
    units: &[char],
    multipliers: &[i64],
    what: &str,
) -> LrResult<(i64, Option<char>)> {
    let v = value.trim();
    let mut num_end = 0;
    for (i, c) in v.char_indices() {
        if c.is_ascii_digit() || c == '.' {
            num_end = i + c.len_utf8();
        } else {
            break;
        }
    }
    let num_part = &v[..num_end];
    let rest = &v[num_end..];
    let unit = if rest.is_empty() {
        None
    } else {
        let c = rest.chars().next().unwrap().to_ascii_lowercase();
        if rest.len() != 1 || !units.contains(&c) {
            return Err(LrError::new(
                LrRc::Value,
                format!("Unknown unit in {} value \"{}\"", what, value),
            ));
        }
        Some(c)
    };

    let num: f64 = num_part
        .parse()
        .map_err(|_| LrError::new(LrRc::Value, format!("Bad {} value \"{}\"", what, value)))?;

    let mult = match unit {
        Some(u) => multipliers[units.iter().position(|x| *x == u).unwrap()],
        None => 1,
    };
    let result = num * mult as f64;
    if result > i64::MAX as f64 || result < i64::MIN as f64 {
        return Err(LrError::new(LrRc::Value, format!("{} value overflow", what)));
    }
    Ok((result as i64, unit))
}

// ---------------------------------------------------------------------------
// RepoConf
// ---------------------------------------------------------------------------

struct RepoFile {
    path: String,
    kf: KeyFile,
    modified: bool,
}

/// A single repository configuration (shared file data between all
/// configs loaded from the same file).
pub struct RepoConf {
    pub id: String,
    file: Rc<RefCell<RepoFile>>,
}

impl RepoConf {
    /// The repo id (group name).
    pub fn id_str(&self) -> String {
        self.id.clone()
    }

    fn kf<R>(&self, f: impl FnOnce(&KeyFile) -> LrResult<R>) -> LrResult<R> {
        let file = self.file.borrow();
        f(&file.kf)
    }

    fn not_set(opt: i32) -> LrError {
        LrError::new(
            LrRc::NotSet,
            format!("Value of option {} is not set", opt),
        )
    }

    fn map_keyfile_err(e: KeyFileError, opt: i32) -> LrError {
        match e {
            KeyFileError::KeyNotFound | KeyFileError::GroupNotFound => Self::not_set(opt),
            KeyFileError::Parse(m) => LrError::new(LrRc::KeyFile, m),
        }
    }

    pub fn get_string(&self, opt: i32, key: &str) -> LrResult<String> {
        self.kf(|kf| {
            kf.get_string(&self.id, key)
                .map_err(|e| Self::map_keyfile_err(e, opt))
        })
    }

    pub fn get_bool(&self, opt: i32, key: &str) -> LrResult<bool> {
        self.kf(|kf| {
            kf.get_boolean(&self.id, key)
                .map_err(|e| Self::map_keyfile_err(e, opt))
        })
    }

    pub fn get_strv(&self, opt: i32, key: &str) -> LrResult<Vec<String>> {
        self.kf(|kf| {
            kf.get_string_list(&self.id, key)
                .map_err(|e| Self::map_keyfile_err(e, opt))
        })
    }

    pub fn get_integer(&self, opt: i32, key: &str) -> LrResult<i64> {
        self.kf(|kf| {
            kf.get_integer(&self.id, key)
                .map_err(|e| Self::map_keyfile_err(e, opt))
        })
    }

    pub fn get_ip_resolve(&self, opt: i32, key: &str) -> LrResult<i64> {
        let v = self.get_string(opt, key)?;
        match v.trim().to_ascii_lowercase().as_str() {
            "ipv4" => Ok(crate::handle::ipresolve::V4),
            "ipv6" => Ok(crate::handle::ipresolve::V6),
            "whatever" => Ok(crate::handle::ipresolve::WHATEVER),
            other => Err(LrError::new(
                LrRc::Value,
                format!("Unknown ip_resolve value '{}'", other),
            )),
        }
    }

    pub fn get_metadata_expire(&self, opt: i32, key: &str) -> LrResult<i64> {
        let v = self.get_string(opt, key)?;
        parse_metadata_expire(&v).map_err(|e| LrError::new(e.code, e.msg))
    }

    pub fn get_bandwidth(&self, opt: i32, key: &str) -> LrResult<i64> {
        let v = self.get_string(opt, key)?;
        parse_bandwidth(&v).map_err(|e| {
            if e.code == LrRc::Value {
                LrError::new(LrRc::Value, "Bytes value may not be negative")
            } else {
                e
            }
        })
    }

    // -- setopt --

    pub fn set_string(&self, key: &str, value: Option<&str>) {
        let mut file = self.file.borrow_mut();
        match value {
            Some(v) => file.kf.set_string(&self.id, key, v),
            None => file.kf.remove_key(&self.id, key),
        }
        file.modified = true;
    }

    pub fn set_bool(&self, key: &str, value: bool) {
        let mut file = self.file.borrow_mut();
        file.kf.set_boolean(&self.id, key, value);
        file.modified = true;
    }

    pub fn set_integer(&self, key: &str, value: i64) {
        let mut file = self.file.borrow_mut();
        file.kf.set_integer(&self.id, key, value);
        file.modified = true;
    }

    pub fn set_strv(&self, key: &str, list: &[&str]) {
        let mut file = self.file.borrow_mut();
        if list.is_empty() {
            file.kf.remove_key(&self.id, key);
        } else {
            file.kf.set_string_list(&self.id, key, list);
        }
        file.modified = true;
    }

    pub fn set_ip_resolve(&self, key: &str, value: i64) -> LrResult<()> {
        let s = match value {
            crate::handle::ipresolve::V4 => "ipv4",
            crate::handle::ipresolve::V6 => "ipv6",
            crate::handle::ipresolve::WHATEVER => "whatever",
            _ => {
                return Err(LrError::new(
                    LrRc::Value,
                    format!("Unknown ip_resolve value '{}'", value),
                ))
            }
        };
        self.set_string(key, Some(s));
        Ok(())
    }

    /// Save this config's file (only when modified).  Works without the
    /// parent `RepoConfs`.
    pub fn save(&self) -> LrResult<()> {
        let f = self.file.borrow();
        if !f.modified {
            return Ok(());
        }
        let data = f.kf.to_data();
        std::fs::write(&f.path, data)
            .map_err(|e| LrError::new(LrRc::KeyFile, format!("Cannot save: {}", e)))
    }
}

/// `LrYumRepoConfs`
pub struct RepoConfs {
    files: Vec<Rc<RefCell<RepoFile>>>,
    confs: Vec<Box<RepoConf>>,
}

impl Default for RepoConfs {
    fn default() -> Self {
        Self::new()
    }
}

impl RepoConfs {
    /// `lr_yum_repoconfs_init`
    pub fn new() -> RepoConfs {
        RepoConfs {
            files: Vec::new(),
            confs: Vec::new(),
        }
    }

    /// `lr_yum_repoconfs_parse`
    pub fn parse(&mut self, filename: &str) -> LrResult<()> {
        let data = std::fs::read_to_string(filename).map_err(|e| {
            LrError::new(LrRc::File, format!("Cannot open file {}: {}", filename, e))
        })?;
        let kf = KeyFile::load_from_data(&data).map_err(|e| match e {
            KeyFileError::Parse(m) => {
                LrError::new(LrRc::KeyFile, format!("Cannot parse key file {}: {}", filename, m))
            }
            other => LrError::new(LrRc::KeyFile, format!("{:?}", other)),
        })?;
        let file = Rc::new(RefCell::new(RepoFile {
            path: filename.to_string(),
            kf,
            modified: false,
        }));
        let group_names = file.borrow().kf.group_names();
        for name in group_names {
            self.confs.push(Box::new(RepoConf {
                id: name,
                file: Rc::clone(&file),
            }));
        }
        self.files.push(file);
        Ok(())
    }

    /// `lr_yum_repoconfs_load_dir`: only *.repo files, raw dir order.
    pub fn load_dir(&mut self, path: &str) -> LrResult<()> {
        let entries = std::fs::read_dir(path).map_err(|e| {
            LrError::new(LrRc::KeyFile, format!("Cannot open dir {}: {}", path, e))
        })?;
        // Raw directory order (no sorting), matching g_dir_open.
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        let _ = &mut names;
        for name in &names {
            if name.ends_with(".repo") {
                let full = format!("{}/{}", path.trim_end_matches('/'), name);
                self.parse(&full)?;
            }
        }
        Ok(())
    }

    /// `lr_yum_repoconfs_add_empty_conf`
    pub fn add_empty_conf(&mut self, filename: &str, ids: &[&str]) -> LrResult<()> {
        // A brand new empty keyfile (file need not exist on disk)
        let kf = KeyFile::default();
        let file = Rc::new(RefCell::new(RepoFile {
            path: filename.to_string(),
            kf,
            modified: false,
        }));
        for id in ids {
            // Register the group
            file.borrow_mut().kf.set_string(id, "", "");
            file.borrow_mut().kf.remove_key(id, "");
            self.confs.push(Box::new(RepoConf {
                id: id.to_string(),
                file: Rc::clone(&file),
            }));
        }
        self.files.push(file);
        Ok(())
    }

    /// The list of configs (stable Box pointers).
    pub fn list(&self) -> &[Box<RepoConf>] {
        &self.confs
    }

    /// `lr_yum_repoconfs_save`: save all files.
    pub fn save_all(&self) -> LrResult<()> {
        for f in &self.files {
            let modified = f.borrow().modified;
            if !modified {
                continue;
            }
            let data = f.borrow().kf.to_data();
            let path = f.borrow().path.clone();
            std::fs::write(&path, data)
                .map_err(|e| LrError::new(LrRc::KeyFile, format!("Cannot save: {}", e)))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = "[minimal-repo-1]\nname=Minimal repo 1 - $basearch\nbaseurl=http://m1.com/linux/$basearch\n\n[minimal-repo-2]\nname=Minimal repo 2 - $basearch\nbaseurl=http://m2.com/linux/$basearch\n";

    const BIG: &str = r#"[big-repo]
name=Maxi repo - $basearch
enabled=1
baseurl=http://foo1.org/pub/linux/$releasever/$basearch/os/
  ftp://ftp.foo2/pub/linux/$releasever/$basearch/os/ https://foo3.org/pub/linux/
mirrorlist=http://foo1.org/mirrorlist
metalink=https://foo1.org/metalink?repo=linux-$releasever&arch=$basearch
mediaid=0
gpgkey=https://foo1.org/linux/foo_signing_key.pub https://foo2.org/linux/foo_signing_key.pub
exclude=package_1 package_2
fastestmirror=1
bandwidth=1M
throttle=50%
ip_resolve=ipv6
metadata_expire=5d
cost=500
priority=10
sslverify=TRUE
skip_if_unavailable=True
"#;

    fn parse_str(data: &str) -> RepoConfs {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.repo");
        std::fs::write(&path, data).unwrap();
        // keep dir alive via leaking the path string
        let path_str = path.to_str().unwrap().to_string();
        std::mem::forget(dir);
        let mut confs = RepoConfs::new();
        confs.parse(&path_str).unwrap();
        confs
    }

    #[test]
    fn parse_minimal() {
        let confs = parse_str(MINIMAL);
        assert_eq!(confs.list().len(), 2);
        let c = &confs.list()[0];
        assert_eq!(c.id, "minimal-repo-1");
        assert_eq!(
            c.get_string(1, "name").unwrap(),
            "Minimal repo 1 - $basearch"
        );
        assert_eq!(
            c.get_strv(3, "baseurl").unwrap(),
            vec!["http://m1.com/linux/$basearch"]
        );
        assert_eq!(
            c.get_string(4, "mirrorlist").unwrap_err().code,
            LrRc::NotSet
        );
        assert_eq!(c.get_bool(2, "enabled").unwrap_err().code, LrRc::NotSet);
    }

    #[test]
    fn parse_big_with_continuation() {
        let confs = parse_str(BIG);
        assert_eq!(confs.list().len(), 1);
        let c = &confs.list()[0];
        assert_eq!(c.id, "big-repo");
        assert!(c.get_bool(2, "enabled").unwrap());
        assert_eq!(
            c.get_strv(3, "baseurl").unwrap(),
            vec![
                "http://foo1.org/pub/linux/$releasever/$basearch/os/",
                "ftp://ftp.foo2/pub/linux/$releasever/$basearch/os/",
                "https://foo3.org/pub/linux/"
            ]
        );
        assert!(c.get_bool(11, "fastestmirror").unwrap());
        assert_eq!(c.get_bandwidth(20, "bandwidth").unwrap(), 1048576);
        assert_eq!(c.get_string(21, "throttle").unwrap(), "50%");
        assert_eq!(c.get_ip_resolve(22, "ip_resolve").unwrap(), 2);
        assert_eq!(c.get_metadata_expire(23, "metadata_expire").unwrap(), 432000);
        assert_eq!(c.get_integer(24, "cost").unwrap(), 500);
        assert!(c.get_bool(27, "sslverify").unwrap());
        assert!(c.get_bool(32, "skip_if_unavailable").unwrap());
        // multiline joined with ';' is a list separator too
        assert_eq!(
            c.get_strv(7, "gpgkey").unwrap(),
            vec![
                "https://foo1.org/linux/foo_signing_key.pub",
                "https://foo2.org/linux/foo_signing_key.pub"
            ]
        );
    }

    #[test]
    fn write_and_reread() {
        let mut confs = RepoConfs::new();
        confs.add_empty_conf("/tmp/librepo-rs-test-repoconf.repo", &["test_id"]).unwrap();
        {
            let c = &confs.list()[0];
            assert_eq!(c.get_string(0, "name").unwrap_err().code, LrRc::NotSet);
            c.set_string("name", Some("test_name"));
            c.set_bool("enabled", true);
            c.set_strv("baseurl", &["url1", "url2"]);
        }
        let path = "/tmp/librepo-rs-test-repoconf.repo";
        confs.save_all().unwrap();
        let content = std::fs::read_to_string(path).unwrap();
        assert!(content.contains("[test_id]"));
        assert!(content.contains("name=test_name"));
        assert!(content.contains("enabled=true"));
        assert!(content.contains("baseurl=url1;url2"));

        let mut confs2 = RepoConfs::new();
        confs2.parse(path).unwrap();
        let c = &confs2.list()[0];
        assert_eq!(c.get_string(1, "name").unwrap(), "test_name");
        assert!(c.get_bool(2, "enabled").unwrap());
        assert_eq!(c.get_strv(3, "baseurl").unwrap(), vec!["url1", "url2"]);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn keyfile_roundtrip_comments() {
        let kf = KeyFile::load_from_data("# comment\n[a]\nb=1\n;c2\nc=2\n").unwrap();
        let out = kf.to_data();
        assert!(out.contains("# comment"));
        assert!(out.contains(";c2"));
        assert!(out.contains("b=1"));
    }

    #[test]
    fn duplicate_keys_rejected() {
        assert!(KeyFile::load_from_data("[a]\nb=1\nb=2\n").is_err());
    }
}
