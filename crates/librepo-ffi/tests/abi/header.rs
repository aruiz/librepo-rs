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

//! The public headers, and what they say compared with `types`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::sys::{exports, pkg_config};
use crate::types::{layouts, DEFAULTS, ENUM_VALUES};

/// The directory that has the generated `librepo/librepo.h`.
fn generated_dir() -> PathBuf {
    match std::env::var_os("LIBREPO_HEADER_DIR").filter(|dir| !dir.is_empty()) {
        Some(dir) => dir.into(),
        None => Path::new(env!("OUT_DIR")).join("include"),
    }
}

fn source_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../include")
}

/// librepo.h without its comments.
fn declarations() -> String {
    let header = std::fs::read_to_string(generated_dir().join("librepo/librepo.h")).unwrap();
    let mut code = String::new();
    for (i, part) in header.split("/*").enumerate() {
        code.push_str(if i == 0 { part } else { part.split_once("*/").unwrap().1 });
    }
    code
}

fn compiler(variable: &str, default: &str) -> Command {
    let mut command = Command::new(std::env::var_os(variable).unwrap_or(default.into()));
    command.arg("-I").arg(generated_dir()).arg("-I").arg(source_dir());
    command.args(["-Wall", "-Wextra", "-Wpedantic", "-Werror"]);
    // Not to be told about the headers of GLib.
    let flags = pkg_config("--cflags");
    command.args(flags.iter().map(|flag| match flag.strip_prefix("-I") {
        Some(dir) => format!("-isystem{dir}"),
        None => flag.clone(),
    }));
    command
}

fn run(command: &mut Command, what: &str) -> String {
    let output = command.output().unwrap_or_else(|e| panic!("{what}: {e}"));
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{what} failed:\n{errors}");
    String::from_utf8(output.stdout).unwrap()
}

/// Compiles and runs a C program, and returns what it prints.
fn c_program(body: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("program.c");
    let program = dir.path().join("program");
    let code = format!(
        "#include <librepo/librepo.h>\n#include <stddef.h>\n#include <stdio.h>\n\
         int main(void)\n{{\n{body}return 0;\n}}\n"
    );
    std::fs::write(&source, code).unwrap();
    let mut compile = compiler("CC", "cc");
    run(compile.arg("-std=c99").arg(&source).arg("-o").arg(&program), "compiling the program");
    run(&mut Command::new(&program), "the program")
}

#[test]
fn every_header_compiles_alone() {
    let mut names = BTreeSet::from(["librepo.h".to_string()]);
    for entry in std::fs::read_dir(source_dir().join("librepo")).unwrap() {
        names.insert(entry.unwrap().file_name().into_string().unwrap());
    }
    assert!(names.len() > 20, "{names:?}");

    let dir = tempfile::tempdir().unwrap();
    let names = Vec::from_iter(names);
    std::thread::scope(|scope| {
        for names in names.chunks(names.len().div_ceil(6)) {
            let dir = dir.path();
            scope.spawn(move || {
                for name in names {
                    let source = dir.join(format!("{name}.c"));
                    std::fs::write(&source, format!("#include <librepo/{name}>\n")).unwrap();
                    let mut c = compiler("CC", "cc");
                    c.args(["-fsyntax-only", "-std=c99"]).arg(&source);
                    run(&mut c, &format!("{name} as C99"));
                    let mut cxx = compiler("CXX", "c++");
                    cxx.args(["-fsyntax-only", "-x", "c++"]).arg(&source);
                    run(&mut cxx, &format!("{name} as C++"));
                }
            });
        }
    });
}

#[test]
fn structures_and_constants_are_as_declared_here() {
    let mut body = String::new();
    let mut expected = Vec::new();
    for layout in layouts() {
        let name = layout.name;
        body += &format!("printf(\"{name} %zu\\n\", sizeof({name}));\n");
        expected.push(format!("{name} {}", layout.size));
        for field in &layout.fields {
            let f = field.name;
            body += &format!(
                "printf(\"{name}.{f} %zu %zu\\n\", offsetof({name}, {f}), \
                 sizeof((({name} *) 0)->{f}));\n"
            );
            expected.push(format!("{name}.{f} {} {}", field.offset, field.size));
        }
    }
    for (name, value) in ENUM_VALUES {
        body += &format!("printf(\"{name} %ld\\n\", (long) {name});\n");
        expected.push(format!("{name} {value}"));
    }
    for (name, value) in DEFAULTS {
        body += &format!("printf(\"{name} %ld\\n\", (long) {name});\n");
        expected.push(format!("{name} {value}"));
    }
    let output = c_program(&body);
    let differences: Vec<_> = output
        .lines()
        .zip(&expected)
        .filter(|(header, tests)| header != tests)
        .map(|(header, tests)| format!("header: {header}, tests: {tests}"))
        .collect();
    assert_eq!(output.lines().count(), expected.len());
    assert!(differences.is_empty(), "{differences:#?}");
}

#[test]
fn no_enum_value_or_structure_is_left_out_here() {
    let code = declarations();
    let bodies = |keyword: &str| -> Vec<(String, String)> {
        code.split(&format!("typedef {keyword}"))
            .skip(1)
            .filter_map(|rest| {
                let (head, rest) = rest.split_once('{')?;
                // Without this, `typedef struct X X;` would match.
                let (body, rest) = rest.split_once('}').filter(|_| !head.contains(';'))?;
                Some((rest.split(';').next()?.trim().to_string(), body.to_string()))
            })
            .collect()
    };

    let mut values = BTreeSet::new();
    for (_, body) in bodies("enum") {
        for value in body.split(',').map(str::trim).filter(|value| !value.is_empty()) {
            values.insert(value.split('=').next().unwrap().trim().to_string());
        }
    }
    let known: BTreeSet<_> = ENUM_VALUES.iter().map(|(name, _)| name.to_string()).collect();
    assert_eq!(values, known);

    let structures: BTreeSet<_> = bodies("struct").into_iter().map(|(name, _)| name).collect();
    let known: BTreeSet<_> = layouts().iter().map(|layout| layout.name.to_string()).collect();
    assert_eq!(structures, known);
}

#[test]
fn version_check() {
    let (major, minor, patch) = ("LR_VERSION_MAJOR", "LR_VERSION_MINOR", "LR_VERSION_PATCH");
    let cases = [
        (format!("{major}, {minor}, {patch}"), true),
        (format!("{major}, {minor}, {patch} - 1"), true),
        (format!("{major}, {minor} - 1, {patch} + 40"), true),
        (format!("{major} - 1, {minor} + 40, {patch} + 40"), true),
        ("0, 0, 0".to_string(), true),
        (format!("{major}, {minor}, {patch} + 1"), false),
        (format!("{major}, {minor} + 1, 0"), false),
        (format!("{major} + 1, 0, 0"), false),
    ];
    let mut body = String::new();
    for (version, _) in &cases {
        // In the preprocessor and in an expression.
        body += &format!("#if LR_VERSION_CHECK({version})\nputs(\"1\");\n#else\nputs(\"0\");\n#endif\n");
        body += &format!("printf(\"%d\\n\", LR_VERSION_CHECK({version}));\n");
    }
    let output = c_program(&body);
    let results: Vec<_> = output.lines().map(|line| line == "1").collect();
    assert_eq!(results.len(), 2 * cases.len());
    for ((version, expected), results) in cases.iter().zip(results.chunks(2)) {
        assert_eq!(results, [*expected; 2], "LR_VERSION_CHECK({version})");
    }
}

/// The names of the functions and variables that librepo.h declares.
fn declared_names() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut in_macro = false;
    for line in declarations().lines() {
        let is_macro = in_macro || line.starts_with('#');
        in_macro = is_macro && line.ends_with('\\');
        // The arguments of a declaration are indented.
        if is_macro || line.starts_with(' ') {
            continue;
        }
        let before = line.split(['(', ';']).next().unwrap();
        let name = before.rsplit([' ', '*']).next().unwrap();
        if name.starts_with("lr_") {
            names.insert(name.to_string());
        }
    }
    names
}

#[test]
fn every_declared_function_is_exported() {
    let names = declared_names();
    for name in ["lr_handle_init", "lr_yum_error_quark", "lr_interrupt", "lr_pathconcat"] {
        assert!(names.contains(name), "{name} was not found in the header");
    }
    assert!(names.len() > 120, "only {} found", names.len());
    let missing: Vec<_> = names.iter().filter(|name| !exports(name)).collect();
    assert!(missing.is_empty(), "not exported: {missing:?}");
}
