# Contributing to librepo-rs, with or without AI tools

These rules apply to every change, however it was written: by hand, with
an AI assistant, or mostly by an agent.

You own what you submit. Whatever tools you used, you are the author and
you answer for the change: its correctness, its tests, and its follow-ups.

Don't put model attributions in commit messages. No `Co-Authored-By`
lines for AI tools, no "Generated with ..." footers. The commit is yours.

Understand what you submit. You should be able to explain every line of a
change, why it's needed and why it's right. If you can't, it isn't ready.
Be honest in reviews about which parts you're unsure of.

Test it. Run `cargo test`, build `librepo.so.0` with `meson compile -C
build`, and run the ABI tests on it with `meson test -C build`. For
changes to download, metadata or ABI behaviour, also run real dnf on the
library, in a container. Say in the commit or the review what you tested
and how. A change nobody ran isn't done.

## Commit messages

Match the existing log (`git log` shows plenty of examples):

- **Title:** says what the commit does, about 65 characters at most, no
  trailing period. Prefix the area when there is one: `downloader:`,
  `yum:`, `repoconf:`, `checksum:`, `gpg:`, `zck:`, `ffi:`, `build:`,
  `ci:`, `docs:`.
- **Body:** usually one or two short paragraphs, three at most. A trivial
  commit needs no body. Wrap at 72 columns.
- **Content:** what changed and why. For a fix, the bug and its cause. For
  a design choice, the reason. A number only when it makes the point.
- **Tone:** plain and colloquial, like explaining the change to a
  colleague. No "This commit ...", no filler, no bullet dumps of every
  detail. The diff already shows the details.
- **No references** to tooling the repo doesn't have: local paths, private
  test setups, or the AI tools and agents that helped write the change.
- **No attribution lines:** no `Co-Authored-By` lines for AI tools, no
  "Generated with" footers.
- **One logical change per commit.** Don't mix a fix with a refactor.

## Documentation

`README.md` covers the project as a whole. Any other document is written
in Markdown and must follow these rules:

- **Purpose:** each document covers one subject and states it in its
  opening sentence. It describes the current behaviour of librepo-rs, and
  leaves out history and future plans.
- **Structure:** organise content under headings, with tables for
  per-item facts (name, behaviour, reason) and lists for enumerations.
  Prose is limited to short introductory sentences.
- **Concision:** state each fact once, in the fewest words that keep it
  accurate. Entries are fragments, not full paragraphs. Do not add
  overviews, summaries, motivation sections or concluding remarks.
- **Precision:** use the exact names of functions, options (`LRO_*`,
  `LRI_*`), error codes, structures and source files. Give the reason for every
  exception or limitation.
- **Accuracy:** verify every statement against the source before
  committing. Counts and lists must match the code. Update the document
  (and `README.md`, if affected) in the same commit as the code change.
- **Exclusions:** do not include directory trees, file-by-file
  inventories, marketing language, emoji, local paths, or references to
  tooling outside this repository.
- **Tone:** neutral and technical. Use the present tense and the third
  person ("librepo-rs keeps ...", not "we keep ...").
