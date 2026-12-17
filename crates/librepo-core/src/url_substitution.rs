// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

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

        let mut i = cur + 1; // past '$'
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

        // Try to substitute; if no variable matches, keep scanning from the
        // end of the attempted name but leave `p` at the '$' so the literal
        // text is preserved in the output.
        let mut substituted = false;
        if i != name_start && (!bracket || (i < url.len() && url[i] == b'}')) {
            let name = &url[name_start..i];
            if let Some((_, val)) = vars.clone().find(|(k, _)| *k == name) {
                if bracket {
                    i += 1;
                }
                out.extend_from_slice(val);
                cur = i;
                p = i;
                substituted = true;
            }
        }
        if !substituted {
            cur = if i > cur + 1 { i } else { cur + 1 };
        }
    }

    if p < url.len() {
        out.extend_from_slice(&url[p..]);
    }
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
}
