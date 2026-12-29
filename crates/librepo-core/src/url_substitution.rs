// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Alternatively, this file may be used under the terms of the GNU Lesser
// General Public License, version 2.1 or (at your option) any later
// version, see LICENSE.lgpl2.1.

//! URL variable substitution.
//!
//! The variables are an ordered list of (var, value) pairs, here a `Vec`;
//! the FFI layer keeps the `GSList` form of `LrUrlVars`.

/// A single `LrVar`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LrVar {
    pub var: String,
    pub val: String,
}

/// Implements `lr_urlvars_set`: replace/insert/remove a variable.
///
/// Returns the new list.  Removing a nonexistent var is a no-op.
pub fn urlvars_set(list: Vec<LrVar>, var: &str, value: Option<&str>) -> Vec<LrVar> {
    match value {
        None => list.into_iter().filter(|vv| vv.var != var).collect(),
        Some(value) => {
            let mut list = list;
            for vv in list.iter_mut() {
                if vv.var == var {
                    vv.val = value.to_string();
                    return list;
                }
            }
            // Newest first.
            list.insert(
                0,
                LrVar {
                    var: var.to_string(),
                    val: value.to_string(),
                },
            );
            list
        }
    }
}

/// Implements `lr_url_substitute`.
///
/// Supports `${var}` and `$var` syntaxes.  A name is `[A-Za-z0-9]` runs
/// optionally joined by single underscores: an underscore belongs to the
/// name only when followed by an alphanumeric char (so `$a_$b` is two
/// variables around a literal `_`).  Unknown variables are left verbatim.
/// A `${var` with a missing `}` is left verbatim.
pub fn url_substitute(url: &str, list: &[LrVar]) -> String {
    let vars = list.iter().map(|v| (v.var.as_bytes(), v.val.as_bytes()));
    let mut out = Vec::with_capacity(url.len());
    url_substitute_into(&mut out, url.as_bytes(), vars);
    // `$` and the name bytes are ASCII, so every split is on a char
    // boundary and both inputs are valid UTF-8.
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Byte-level substitution, appending to `out`.  Allocation-free apart from
/// `out` itself; `vars` yields `(name, value)` pairs in lookup order (first
/// match wins) and is walked once per `$` that starts a candidate name.
pub fn url_substitute_into<'a, I>(out: &mut Vec<u8>, url: &[u8], vars: I)
where
    I: Iterator<Item = (&'a [u8], &'a [u8])> + Clone,
{
    let mut cur = 0usize; // scan position
    let mut p = 0usize; // start of unprocessed plain text

    while cur < url.len() {
        if url[cur] != b'$' {
            cur += 1;
            continue;
        }

        // Variable starts; plain text before it must be flushed.
        if cur > p {
            out.extend_from_slice(&url[p..cur]);
            p = cur;
        }

        // Try to substitute; on no match keep scanning from the end of the
        // attempted name but leave `p` at the '$' so the literal text is
        // preserved in the output.
        let (name, bracket, i) = scan_variable(url, cur);
        match name.and_then(|name| vars.clone().find(|(k, _)| *k == name)) {
            Some((_, val)) => {
                // A matched bracketed name consumes its closing '}'.
                let end = if bracket { i + 1 } else { i };
                out.extend_from_slice(val);
                cur = end;
                p = end;
            }
            None => cur = i.max(cur + 1),
        }
    }

    if p < url.len() {
        out.extend_from_slice(&url[p..]);
    }
}

/// Scan the variable name introduced by the '$' at `dollar`: the name
/// when it is well-formed (non-empty, and closed when `${...}`-bracketed),
/// whether it was bracketed, and the index just past the name (before any
/// closing brace).  The index is returned for malformed attempts too, so
/// scanning can resume after them.
fn scan_variable(url: &[u8], dollar: usize) -> (Option<&[u8]>, bool, usize) {
    let mut i = dollar + 1; // past '$'
    let bracket = i < url.len() && url[i] == b'{';
    if bracket {
        i += 1;
    }
    let name_start = i;
    while i < url.len()
        && (url[i].is_ascii_alphanumeric()
            || (url[i] == b'_' && i + 1 < url.len() && url[i + 1].is_ascii_alphanumeric()))
    {
        i += 1;
    }
    let name =
        (i != name_start && (!bracket || (i < url.len() && url[i] == b'}'))).then(|| &url[name_start..i]);
    (name, bracket, i)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vec<LrVar> {
        let mut out = Vec::new();
        for (var, val) in pairs {
            out = urlvars_set(out, var, Some(val));
        }
        out
    }

    #[test]
    fn set_replace_remove() {
        let l = urlvars_set(Vec::new(), "a", Some("1"));
        let l = urlvars_set(l, "b", Some("2"));
        assert_eq!(l.len(), 2);
        let l = urlvars_set(l, "a", Some("x"));
        assert_eq!(l.len(), 2);
        assert!(l.iter().any(|v| v.var == "a" && v.val == "x"));
        let l = urlvars_set(l, "a", None);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].var, "b");
        let l = urlvars_set(l, "missing", None);
        assert_eq!(l.len(), 1);
    }

    #[test]
    fn substitute_basic() {
        let l = vars(&[("releasever", "f18"), ("basearch", "x86_64")]);
        assert_eq!(url_substitute("http://foo/$releasever", &l), "http://foo/f18");
        assert_eq!(
            url_substitute("http://foo/${releasever}/$basearch", &l),
            "http://foo/f18/x86_64"
        );
        // Unknown var stays verbatim
        assert_eq!(url_substitute("$unknown", &l), "$unknown");
        assert_eq!(url_substitute("${unknown", &l), "${unknown");
        // Trailing underscore rule: "$a_" stops at "a" (underscore not
        // followed by alnum is not part of the name)
        assert_eq!(url_substitute("$a_", &vars(&[("a", "X")])), "X_");
        assert_eq!(url_substitute("$a_b", &vars(&[("a_b", "Y")])), "Y");
        // Consecutive vars
        assert_eq!(
            url_substitute("$a$a", &vars(&[("a", "X")])),
            "XX"
        );
        // Empty list: verbatim copy
        assert_eq!(url_substitute("plain", &[]), "plain");
    }

    #[test]
    fn bytes_path_is_byte_exact_and_first_match_wins() {
        let vars: Vec<(&[u8], &[u8])> = vec![(b"a", b"\xff1"), (b"a", b"shadowed")];
        let mut out = Vec::new();
        url_substitute_into(&mut out, b"\xfe/$a/${a}/$b", vars.iter().copied());
        assert_eq!(out, b"\xfe/\xff1/\xff1/$b");
    }

    #[test]
    fn failed_attempts_keep_literal_text() {
        let l = vars(&[("a", "X")]);
        // Unclosed bracket: no lookup, literal preserved
        assert_eq!(url_substitute("${a", &l), "${a");
        assert_eq!(url_substitute("${}", &l), "${}");
        assert_eq!(url_substitute("$", &l), "$");
        assert_eq!(url_substitute("a$", &l), "a$");
        // A matched bracket consumes its closing brace
        assert_eq!(url_substitute("${a}", &l), "X");
    }
}
