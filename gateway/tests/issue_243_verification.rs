//! The issue #243 verification ledger, held to the repository (item 22).
//!
//! `docs/testing/issue-243-verification.md` maps each of the 40 bullets
//! under "Required verification" in issue #243 to the tests and CI jobs
//! that exercise it. A ledger like that rots quietly: a test is renamed, a
//! job key changes, a PostgreSQL test is credited to a job in which it
//! returns early, and the row still reads as evidence. These tests keep the
//! citations real. They do not judge whether a cited test exercises what its
//! row claims; a reviewer does that.
//!
//! The rules, so that a failure can be read without this file:
//!
//! - The ledger lists the 40 IDs once each, in issue order.
//! - Status is `automated`, `partial` or `gap`. A `gap` cites no evidence
//!   (`—`) and every other row cites some; Missing is `n/a` exactly when the
//!   row is `automated`; the CI job column is `—` exactly when the evidence
//!   is.
//! - A cited `path#name` must exist: for `.rs`, a function `name` under an
//!   attribute block holding `#[test]` or `#[tokio::test` and no `#[ignore`;
//!   for `.ts`, `.tsx`, `.js` and `.mjs`, an `it(` or `test(` call whose first
//!   argument is exactly `name`; for `.py`, `def name(`; for a workflow file,
//!   a job key. A `.md` reference only needs its file. An evidence cell takes
//!   tests and workflow jobs only.
//! - Every CI job named is a job key of its workflow. A Rust test that needs
//!   PostgreSQL (its body, or a helper or macro of its file that it calls,
//!   reads `GATEWAY_TEST_` or calls `locator()`) returns early in `test`, so
//!   its row names a job that sets the database. Every other Rust test runs
//!   in `test`; Vitest runs in `admin-ui`; a Playwright spec runs in
//!   `admin-ui` only if `admin-ui/playwright.issue240.config.ts` matches it;
//!   a screenshot spec is evidence only when it is one of
//!   `GATING_SCREENSHOT_SPECS`, which fail on what they find, and never when
//!   it only captures; any other file needs a named job whose workflow text
//!   names it. Every job a row names must run at least
//!   one of the row's evidence items, by the same rules (`security-coverage`
//!   runs only `gateway/src` and `ggctl` Rust tests, `ggctl` only `ggctl` and
//!   `gateway-config` ones). A test ignored through `#[cfg_attr(..., ignore)]`
//!   counts as ignored.
//! - Every repository path in backticks, and every relative link, exists.
//!
//! `DOCS` lists the ledger, the Policy Studio privacy and threat documents,
//! the policy migration guide and the operator guides (the Policy Studio
//! guide, the recovery and lockout guide and the Docker Compose operating
//! notes). Their backticked `path#name` tokens, ledger IDs, paths and links
//! are held to the same rules.
//!
//! It needs no database: it reads files, so `cargo test --workspace` runs it
//! on every pull request.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

/// The ledger, relative to the repository root.
const LEDGER: &str = "docs/testing/issue-243-verification.md";

/// Every document these checks read.
const DOCS: &[&str] = &[
    LEDGER,
    "docs/policy-studio-privacy.md",
    "docs/policy-studio-threats.md",
    "docs/policy-migration.md",
    "docs/policy-studio-guide.md",
    "docs/deployment/recovery-and-lockout.md",
    "docs/deployment/compose-operating-notes.md",
];

/// The workflow whose job keys the ledger's CI job column names.
const CI_WORKFLOW: &str = ".github/workflows/ci.yml";

/// The Playwright configuration the `admin-ui` job runs live specs through.
const LIVE_PLAYWRIGHT_CONFIG: &str = "admin-ui/playwright.issue240.config.ts";

/// The screenshot specs that judge what they see. The `admin-ui` job runs
/// every `*.screenshot.spec.ts` file; the others capture images and compare
/// them with nothing, so they are never evidence.
const GATING_SCREENSHOT_SPECS: &[&str] = &[
    "admin-ui/tests/policy-studio-accessibility.screenshot.spec.ts",
    "admin-ui/tests/policy-studio-visual.screenshot.spec.ts",
];

/// The jobs that set `GATEWAY_TEST_POSTGRES_URL_FILE`.
const POSTGRES_JOBS: &[&str] = &[
    "postgres-foundation-pg",
    "postgres-foundation-tls",
    "ha-release-gate",
];

/// The issue's "Required verification" sections, as ID infixes and the
/// number of bullets each holds, in issue order.
const SECTIONS: &[(&str, usize)] = &[
    ("EVAL", 7),
    ("ISO", 4),
    ("REPLAY", 7),
    ("ANALYZER", 4),
    ("PUB", 5),
    ("EVIDENCE", 7),
    ("UI", 6),
];

const STATUSES: &[&str] = &["automated", "partial", "gap"];

/// The mark of an empty evidence or CI job cell.
const NONE: &str = "—";

/// Backticked paths under these prefixes are checked for existence.
const PATH_PREFIXES: &[&str] = &[
    "gateway/",
    "gateway-config/",
    "ggctl/",
    "admin-ui/",
    "docs/",
    "scripts/",
    ".github/",
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the gateway crate should live directly under the repo root")
        .to_path_buf()
}

/// A repository file, with line endings normalised, or `None` when it is
/// absent.
///
/// A Windows checkout with `core.autocrlf` on hands back `\r\n`; every
/// search below is by line, so the text is normalised once here.
fn read_optional(relative: &str) -> Option<String> {
    fs::read_to_string(repo_root().join(relative))
        .ok()
        .map(|text| text.replace("\r\n", "\n"))
}

fn read(relative: &str) -> String {
    read_optional(relative).unwrap_or_else(|| panic!("failed to read {relative}"))
}

fn exists(relative: &str) -> bool {
    repo_root().join(relative).is_file()
}

/// Fails with every problem found, one per line.
fn assert_none(test: &str, problems: &[String]) {
    assert!(
        problems.is_empty(),
        "{test}: {} problem(s):\n{}",
        problems.len(),
        problems.join("\n")
    );
}

// ---------------------------------------------------------------------------
// The ledger's rows
// ---------------------------------------------------------------------------

struct Row {
    id: String,
    status: String,
    evidence: String,
    jobs: String,
    missing: String,
}

impl Row {
    fn evidence_items(&self) -> Vec<&str> {
        split_items(&self.evidence)
    }

    fn job_items(&self) -> Vec<&str> {
        split_items(&self.jobs)
    }
}

/// The items of a `; `-separated cell, or none for `—`.
fn split_items(cell: &str) -> Vec<&str> {
    if cell == NONE {
        return Vec::new();
    }
    cell.split("; ").map(str::trim).collect()
}

/// Every table row of the ledger whose first cell is a `V-` ID.
fn ledger_rows(ledger: &str) -> Vec<Row> {
    ledger
        .lines()
        .filter(|line| line.starts_with("| V-"))
        .map(|line| {
            let cells: Vec<&str> = line
                .trim()
                .trim_start_matches('|')
                .trim_end_matches('|')
                .split('|')
                .map(str::trim)
                .collect();
            assert!(
                cells.len() == 6,
                "{LEDGER}: {}: a row has six cells (ID, Requirement, Status, Evidence, CI job, \
                 Missing), this one has {}",
                cells.first().copied().unwrap_or("?"),
                cells.len()
            );
            Row {
                id: cells[0].to_owned(),
                status: cells[2].to_owned(),
                evidence: cells[3].to_owned(),
                jobs: cells[4].to_owned(),
                missing: cells[5].to_owned(),
            }
        })
        .collect()
}

fn expected_ids() -> Vec<String> {
    SECTIONS
        .iter()
        .flat_map(|(section, count)| (1..=*count).map(move |n| format!("V-{section}-{n:02}")))
        .collect()
}

// ---------------------------------------------------------------------------
// Workflows and the live Playwright configuration
// ---------------------------------------------------------------------------

/// The job keys of a workflow: after the `jobs:` line, every line of exactly
/// two spaces, a key and a colon, until the next top-level key.
fn job_keys(workflow: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let mut in_jobs = false;
    for line in workflow.lines() {
        if line == "jobs:" {
            in_jobs = true;
            continue;
        }
        if !in_jobs {
            continue;
        }
        if !line.is_empty() && !line.starts_with(' ') && !line.starts_with('#') {
            break;
        }
        let key = line
            .strip_prefix("  ")
            .filter(|rest| !rest.starts_with(' '))
            .and_then(|rest| rest.strip_suffix(':'))
            .filter(|key| !key.is_empty() && !key.contains([' ', ':', '#']));
        if let Some(key) = key {
            keys.insert(key.to_owned());
        }
    }
    keys
}

/// One job's lines of a workflow, from its key to the next job key.
fn job_block<'a>(workflow: &'a str, key: &str) -> Vec<&'a str> {
    let header = format!("  {key}:");
    let mut lines = workflow.lines().skip_while(|line| *line != header);
    let mut block: Vec<&str> = lines.next().into_iter().collect();
    block.extend(lines.take_while(|line| {
        line.is_empty() || line.starts_with("   ") || line.trim_start().starts_with('#')
    }));
    block
}

/// The workflow file a CI job item names: `ci.yml` for a bare key, or the
/// file of a `workflow.yml#job` pair.
fn job_workflow(job: &str) -> (String, &str) {
    match job.split_once('#') {
        Some((file, key)) => (format!(".github/workflows/{file}"), key),
        None => (CI_WORKFLOW.to_owned(), job),
    }
}

/// The spec files `testMatch` names in the live Playwright configuration.
fn live_specs() -> BTreeSet<String> {
    let config = read(LIVE_PLAYWRIGHT_CONFIG);
    let start = config
        .find("testMatch: [")
        .unwrap_or_else(|| panic!("{LIVE_PLAYWRIGHT_CONFIG}: no `testMatch: [` list"));
    let list = &config[start + "testMatch: [".len()..];
    let list = &list[..list.find(']').unwrap_or(list.len())];
    list.split(',')
        .map(|item| item.trim().trim_matches(['\'', '"']).to_owned())
        .filter(|item| !item.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------
// Finding a cited test
// ---------------------------------------------------------------------------

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// The name a line defines, if it opens a function or a `macro_rules!`.
fn definition(line: &str) -> Option<&str> {
    let mut rest = line.trim_start();
    if let Some(after) = rest.strip_prefix("macro_rules!") {
        return identifier(after.trim_start());
    }
    for prefix in ["pub(crate) ", "pub(super) ", "pub "] {
        if let Some(after) = rest.strip_prefix(prefix) {
            rest = after;
            break;
        }
    }
    rest = rest.strip_prefix("async ").unwrap_or(rest);
    identifier(rest.strip_prefix("fn ")?)
}

fn identifier(text: &str) -> Option<&str> {
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    (end > 0).then(|| &text[..end])
}

/// Every identifier a body calls as a function or a macro.
fn calls(body: &str) -> BTreeSet<&str> {
    let mut found = BTreeSet::new();
    let bytes = body.as_bytes();
    let mut start = None;
    for (index, byte) in bytes.iter().enumerate() {
        let word = byte.is_ascii_alphanumeric() || *byte == b'_';
        match (word, start) {
            (true, None) => start = Some(index),
            (false, Some(from)) => {
                let next = if *byte == b'!' {
                    bytes.get(index + 1)
                } else {
                    Some(byte)
                };
                if next == Some(&b'(') {
                    found.insert(&body[from..index]);
                }
                start = None;
            }
            _ => {}
        }
    }
    found
}

/// A function or macro definition of a Rust file.
struct Block<'a> {
    name: &'a str,
    start: usize,
    body: String,
    is_macro: bool,
}

fn blocks<'a>(lines: &[&'a str]) -> Vec<Block<'a>> {
    let mut found = Vec::new();
    for (start, line) in lines.iter().enumerate() {
        let Some(name) = definition(line) else {
            continue;
        };
        let depth = indent(line);
        let end = (start + 1..lines.len())
            .find(|&next| {
                let other = lines[next];
                !other.trim().is_empty()
                    && indent(other) <= depth
                    && (definition(other).is_some() || other.trim_start().starts_with("#["))
            })
            .unwrap_or(lines.len());
        found.push(Block {
            name,
            start,
            body: lines[start + 1..end].join("\n"),
            is_macro: line.trim_start().starts_with("macro_rules!"),
        });
    }
    found
}

/// The attribute and comment lines directly above line `start`.
fn attributes<'a>(lines: &[&'a str], start: usize) -> Vec<&'a str> {
    let mut collected = Vec::new();
    let mut at = start;
    while at > 0 {
        let line = lines[at - 1].trim();
        if line.starts_with("#[") || line.starts_with("//") {
            collected.push(line);
            at -= 1;
            continue;
        }
        // The tail of an attribute spread over several lines.
        if line.ends_with(']') {
            let opening = (at.saturating_sub(20)..at - 1)
                .rev()
                .find(|&earlier| lines[earlier].trim().starts_with("#["));
            if let Some(opening) = opening {
                collected.extend(lines[opening..at].iter().map(|line| line.trim()));
                at = opening;
                continue;
            }
        }
        break;
    }
    collected
}

/// Whether an attribute block ignores its test: `#[ignore]`, or a
/// `#[cfg_attr(..., ignore)]` (on one line or spread over several), which
/// ignores it wherever its condition holds.
fn is_ignored(attributes: &[&str]) -> bool {
    let code: Vec<&str> = attributes
        .iter()
        .copied()
        .filter(|line| !line.starts_with("//"))
        .collect();
    code.iter().any(|line| line.starts_with("#[ignore"))
        || (code.iter().any(|line| line.contains("cfg_attr("))
            && code.iter().any(|line| {
                line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .any(|word| word == "ignore")
            }))
}

/// What is known of a Rust test found by name.
struct RustTest {
    ignored: bool,
    postgres: bool,
}

/// Every test function called `name` in a Rust source file.
///
/// A test needs PostgreSQL when its body, or a function or macro of the same
/// file that it calls (however indirectly), reads `GATEWAY_TEST_` or calls
/// `locator()`: such a test returns early, passing, where the database is
/// not configured.
fn rust_tests(source: &str, name: &str) -> Vec<RustTest> {
    let lines: Vec<&str> = source.lines().collect();
    let blocks = blocks(&lines);
    let mut gated: BTreeSet<&str> = BTreeSet::new();
    loop {
        let before = gated.len();
        for block in &blocks {
            if block.body.contains("locator()")
                || block.body.contains("GATEWAY_TEST_")
                || calls(&block.body).iter().any(|call| gated.contains(call))
            {
                gated.insert(block.name);
            }
        }
        if gated.len() == before {
            break;
        }
    }
    blocks
        .iter()
        .filter(|block| block.name == name && !block.is_macro)
        .filter_map(|block| {
            let attributes = attributes(&lines, block.start);
            let is_test = attributes
                .iter()
                .any(|line| line.starts_with("#[test]") || line.starts_with("#[tokio::test"));
            is_test.then(|| RustTest {
                ignored: is_ignored(&attributes),
                postgres: block.body.contains("locator()")
                    || block.body.contains("GATEWAY_TEST_")
                    || calls(&block.body).iter().any(|call| gated.contains(call)),
            })
        })
        .collect()
}

/// Whether a JavaScript or TypeScript source holds an `it(` or `test(` call
/// whose first argument is exactly `title`.
fn js_has_test(source: &str, title: &str) -> bool {
    ["it(", "test("].iter().any(|callee| {
        source.match_indices(callee).any(|(at, _)| {
            let preceded = source[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$');
            if preceded {
                return false;
            }
            let argument = source[at + callee.len()..].trim_start();
            ['\'', '"', '`'].iter().any(|quote| {
                let escaped = title.replace(*quote, &format!("\\{quote}"));
                [title.to_owned(), escaped].iter().any(|text| {
                    argument
                        .strip_prefix(*quote)
                        .and_then(|rest| rest.strip_prefix(text.as_str()))
                        .is_some_and(|rest| rest.starts_with(*quote))
                })
            })
        })
    })
}

/// Whether CI job `job` (a `ci.yml` key, or `workflow.yml#job`) runs the
/// evidence item at `path`, resolved as `cited`. A cited workflow job runs
/// in itself. A Rust test that needs PostgreSQL runs only in a job that sets
/// the database; any other Rust test runs in `test` (`cargo test
/// --workspace`), in `security-coverage` when it is a `gateway` binary or
/// `ggctl` test (`cargo llvm-cov -p gateway --bin gateway` and `-p ggctl`),
/// and in `ggctl` when it is a `ggctl` or `gateway-config` test. A script
/// under `admin-ui/` runs in `admin-ui`; any other script runs in a job whose
/// workflow text names its file.
fn job_runs(job: &str, path: &str, cited: &Cited) -> bool {
    match cited {
        Cited::Job { job: cited } => cited == job,
        Cited::Rust { postgres: true } => POSTGRES_JOBS.contains(&job),
        Cited::Rust { postgres: false } => match job {
            "test" => true,
            "security-coverage" => path.starts_with("gateway/src/") || path.starts_with("ggctl/"),
            "ggctl" => path.starts_with("ggctl/") || path.starts_with("gateway-config/"),
            _ => false,
        },
        Cited::Script { .. } if path.starts_with("admin-ui/") => job == "admin-ui",
        Cited::Script { .. } => {
            let file_name = path.rsplit('/').next().unwrap_or(path);
            let (file, key) = job_workflow(job);
            read_optional(&file).is_some_and(|text| {
                job_block(&text, key)
                    .iter()
                    .any(|line| line.contains(file_name))
            })
        }
        Cited::Document => false,
    }
}

/// Whether `path` is a screenshot spec that only captures.
fn only_captures(path: &str) -> bool {
    path.ends_with(".screenshot.spec.ts") && !GATING_SCREENSHOT_SPECS.contains(&path)
}

/// A cited reference, resolved.
enum Cited {
    Rust { postgres: bool },
    Script { path: String },
    Job { job: String },
    Document,
}

/// Resolves a `path#name` token, or says which rule it breaks.
fn resolve(token: &str, evidence: bool) -> Result<Cited, String> {
    let (path, name) = token
        .split_once('#')
        .ok_or_else(|| "is not a `path#name` reference".to_owned())?;
    let extension = path
        .rsplit('/')
        .next()
        .and_then(|file| file.rsplit_once('.'))
        .map(|(_, extension)| extension)
        .unwrap_or("");
    if only_captures(path) {
        return Err("this screenshot spec compares nothing and is never evidence".to_owned());
    }
    let source = || read_optional(path).ok_or_else(|| format!("{path} does not exist"));
    match extension {
        "rs" => {
            let tests = rust_tests(&source()?, name);
            if tests.is_empty() {
                return Err(format!(
                    "{path} has no `#[test]` or `#[tokio::test]` function `{name}`"
                ));
            }
            if tests.iter().all(|test| test.ignored) {
                return Err(format!("{path}: `{name}` is `#[ignore]`d"));
            }
            Ok(Cited::Rust {
                postgres: tests.iter().any(|test| test.postgres),
            })
        }
        "ts" | "tsx" | "js" | "mjs" => {
            if js_has_test(&source()?, name) {
                Ok(Cited::Script {
                    path: path.to_owned(),
                })
            } else {
                Err(format!(
                    "{path} has no `it(` or `test(` titled exactly `{name}`"
                ))
            }
        }
        "py" => {
            if source()?.contains(&format!("def {name}(")) {
                Ok(Cited::Script {
                    path: path.to_owned(),
                })
            } else {
                Err(format!("{path} has no `def {name}(`"))
            }
        }
        "yml" | "yaml" if path.starts_with(".github/workflows/") => {
            if !job_keys(&source()?).contains(name) {
                return Err(format!("{path} has no job `{name}`"));
            }
            let file = path.trim_start_matches(".github/workflows/");
            let job = if path == CI_WORKFLOW {
                name.to_owned()
            } else {
                format!("{file}#{name}")
            };
            Ok(Cited::Job { job })
        }
        "md" if !evidence => {
            if exists(path) {
                Ok(Cited::Document)
            } else {
                Err(format!("{path} does not exist"))
            }
        }
        _ if evidence => Err(format!(
            "`.{extension}` is not evidence: cite a test (.rs, .ts, .tsx, .js, .mjs, .py) \
             or a workflow job"
        )),
        _ => Err(format!("`.{extension}` references are not checked")),
    }
}

// ---------------------------------------------------------------------------
// References in prose
// ---------------------------------------------------------------------------

/// Every backticked span of a document.
fn backticked(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

fn has_extension(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|file| file.contains('.') && !file.ends_with('.'))
}

/// Backticked `path#name` tokens: a repository path with a file extension,
/// then `#`.
fn backticked_references(text: &str) -> Vec<&str> {
    backticked(text)
        .into_iter()
        .filter(|span| {
            span.split_once('#').is_some_and(|(path, _)| {
                PATH_PREFIXES.iter().any(|prefix| path.starts_with(prefix))
                    && has_extension(path)
                    && !path.contains([' ', '*'])
            })
        })
        .collect()
}

/// The target of every Markdown link `](target)` in a document.
fn link_targets(text: &str) -> Vec<&str> {
    text.match_indices("](")
        .filter_map(|(at, _)| {
            let rest = &text[at + 2..];
            rest.find(')').map(|end| &rest[..end])
        })
        .collect()
}

/// Ledger IDs a document cites.
fn ledger_ids(text: &str) -> BTreeSet<&str> {
    text.match_indices("V-")
        .filter_map(|(at, _)| {
            let rest = &text[at..];
            let end = rest
                .find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-'))
                .unwrap_or(rest.len());
            let id = &rest[..end];
            let parts: Vec<&str> = id.split('-').collect();
            (parts.len() == 3 && parts[2].len() == 2 && !parts[1].is_empty()).then_some(id)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The checks
// ---------------------------------------------------------------------------

#[test]
fn the_ledger_lists_every_required_verification_row_once_in_order() {
    let rows = ledger_rows(&read(LEDGER));
    let listed: Vec<String> = rows.iter().map(|row| row.id.clone()).collect();
    let expected = expected_ids();
    let mut problems = Vec::new();
    let mut seen = BTreeMap::new();
    for id in &listed {
        *seen.entry(id.as_str()).or_insert(0) += 1;
    }
    for (id, count) in &seen {
        if *count > 1 {
            problems.push(format!(
                "{LEDGER}: {id}: listed {count} times, once expected"
            ));
        }
        if !expected.iter().any(|known| known == id) {
            problems.push(format!("{LEDGER}: {id}: not a Required verification row"));
        }
    }
    for id in &expected {
        if !seen.contains_key(id.as_str()) {
            problems.push(format!("{LEDGER}: {id}: missing"));
        }
    }
    if problems.is_empty() && listed != expected {
        problems.push(format!(
            "{LEDGER}: the rows are out of issue order: {}",
            listed.join(", ")
        ));
    }
    assert_none(
        "the_ledger_lists_every_required_verification_row_once_in_order",
        &problems,
    );
}

#[test]
fn ledger_statuses_evidence_and_missing_columns_agree() {
    let mut problems = Vec::new();
    for row in ledger_rows(&read(LEDGER)) {
        let id = &row.id;
        let mut problem = |rule: &str| problems.push(format!("{LEDGER}: {id}: {rule}"));
        if !STATUSES.contains(&row.status.as_str()) {
            problem("status is not one of automated, partial, gap");
        }
        let gap = row.status == "gap";
        if gap && row.evidence != NONE {
            problem("a gap cites no evidence; its Evidence cell is `—`");
        }
        if !gap && row.evidence_items().iter().all(|item| item.is_empty()) {
            problem("an automated or partial row cites at least one evidence item");
        }
        if row.evidence_items().iter().any(|item| item.is_empty()) {
            problem("an evidence cell holds an empty item");
        }
        if (row.missing == "n/a") != (row.status == "automated") {
            problem("Missing is `n/a` exactly when the status is automated");
        }
        if row.missing.is_empty() {
            problem("Missing is empty");
        }
        if row.jobs.is_empty() || row.job_items().iter().any(|job| job.is_empty()) {
            problem("the CI job cell is empty");
        }
        if (row.jobs == NONE) != (row.evidence == NONE) {
            problem("the CI job is `—` exactly when the evidence is `—`");
        }
    }
    assert_none(
        "ledger_statuses_evidence_and_missing_columns_agree",
        &problems,
    );
}

#[test]
fn every_cited_test_exists_and_is_not_ignored() {
    let mut problems = Vec::new();
    for row in ledger_rows(&read(LEDGER)) {
        for item in row.evidence_items() {
            if let Err(rule) = resolve(item, true) {
                problems.push(format!("{LEDGER}: {}: {item}: {rule}", row.id));
            }
        }
    }
    let ids: BTreeSet<String> = expected_ids().into_iter().collect();
    for doc in DOCS {
        let text = read(doc);
        for token in backticked_references(&text) {
            if let Err(rule) = resolve(token, false) {
                problems.push(format!("{doc}: {token}: {rule}"));
            }
        }
        if *doc != LEDGER {
            for id in ledger_ids(&text) {
                if !ids.contains(id) {
                    problems.push(format!("{doc}: {id}: not a ledger ID"));
                }
            }
        }
    }
    assert_none("every_cited_test_exists_and_is_not_ignored", &problems);
}

#[test]
fn every_named_ci_job_exists_and_runs_the_cited_tests() {
    let live = live_specs();
    let mut workflows: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut problems = Vec::new();
    for row in ledger_rows(&read(LEDGER)) {
        let id = &row.id;
        let jobs = row.job_items();
        for job in &jobs {
            let (file, key) = job_workflow(job);
            let text = workflows
                .entry(file.clone())
                .or_insert_with(|| read_optional(&file));
            match text {
                None => problems.push(format!("{LEDGER}: {id}: {job}: {file} does not exist")),
                Some(text) if !job_keys(text).contains(key) => {
                    problems.push(format!("{LEDGER}: {id}: {job}: not a job key of {file}"));
                }
                Some(_) => {}
            }
            if job.contains('#') && !row.missing.contains("not a pull-request check") {
                problems.push(format!(
                    "{LEDGER}: {id}: {job}: a job outside ci.yml is noted in Missing as not a \
                     pull-request check"
                ));
            }
        }
        let names = |job: &str| jobs.contains(&job);
        let mut ran: BTreeSet<&str> = BTreeSet::new();
        let mut all_resolved = true;
        for item in row.evidence_items() {
            if item.split('#').next().is_some_and(only_captures) {
                problems.push(format!(
                    "{LEDGER}: {id}: {item}: this screenshot spec compares nothing and no job \
                     counts it as evidence"
                ));
                continue;
            }
            let Ok(cited) = resolve(item, true) else {
                // every_cited_test_exists_and_is_not_ignored reports it.
                all_resolved = false;
                continue;
            };
            let path = item.split('#').next().unwrap_or(item);
            ran.extend(
                jobs.iter()
                    .copied()
                    .filter(|job| job_runs(job, path, &cited)),
            );
            let rule = match cited {
                Cited::Rust { postgres: true, .. }
                    if !POSTGRES_JOBS.iter().any(|job| names(job)) =>
                {
                    Some(format!(
                        "needs PostgreSQL and returns early in `test`; name one of {}",
                        POSTGRES_JOBS.join(", ")
                    ))
                }
                Cited::Rust {
                    postgres: false, ..
                } if !names("test") => Some("a Rust test runs in `test`; name it".to_owned()),
                Cited::Rust { .. } => None,
                Cited::Script { path } if path.starts_with("admin-ui/tests/") => {
                    let file = path.trim_start_matches("admin-ui/tests/");
                    if !live.contains(file) && !GATING_SCREENSHOT_SPECS.contains(&path.as_str()) {
                        Some(format!(
                            "{LIVE_PLAYWRIGHT_CONFIG} does not match this spec, so no job runs it"
                        ))
                    } else if !names("admin-ui") {
                        Some("a Playwright spec runs in `admin-ui`; name it".to_owned())
                    } else {
                        None
                    }
                }
                Cited::Script { path } if path.starts_with("admin-ui/src/") => {
                    (!names("admin-ui")).then(|| "Vitest runs in `admin-ui`; name it".to_owned())
                }
                Cited::Script { path } => {
                    let file_name = path.rsplit('/').next().unwrap_or(&path).to_owned();
                    let run = jobs.iter().any(|job| {
                        let (file, key) = job_workflow(job);
                        read_optional(&file).is_some_and(|text| {
                            job_block(&text, key)
                                .iter()
                                .any(|line| line.contains(&file_name))
                        })
                    });
                    (!run).then(|| "no named job's workflow text names this file".to_owned())
                }
                Cited::Job { job } => (!names(&job))
                    .then(|| format!("cites job `{job}` but the CI job column does not name it")),
                Cited::Document => None,
            };
            if let Some(rule) = rule {
                problems.push(format!("{LEDGER}: {id}: {item}: {rule}"));
            }
        }
        if all_resolved {
            for job in jobs.iter().filter(|job| !ran.contains(*job)) {
                problems.push(format!(
                    "{LEDGER}: {id}: {job}: no evidence item of this row runs in this job"
                ));
            }
        }
    }
    assert_none(
        "every_named_ci_job_exists_and_runs_the_cited_tests",
        &problems,
    );
}

#[test]
fn the_ignore_and_job_rules_bite_on_synthetic_input() {
    assert!(is_ignored(&["#[test]", "#[ignore]"]));
    assert!(is_ignored(&["#[test]", "#[cfg_attr(windows, ignore)]"]));
    assert!(is_ignored(&[
        "#[tokio::test]",
        "#[cfg_attr(",
        "not(feature = \"postgres\"),",
        "ignore = \"needs a database\"",
        ")]",
    ]));
    assert!(!is_ignored(&["#[test]", "// ignore this comment"]));
    assert!(!is_ignored(&[
        "#[test]",
        "#[cfg_attr(windows, allow(unused))]"
    ]));
    let source = [
        "#[test]",
        "#[cfg_attr(windows, ignore)]",
        "fn skipped_on_windows() {",
        "}",
        "",
    ]
    .join("\n");
    let found = rust_tests(&source, "skipped_on_windows");
    assert!(!found.is_empty() && found.iter().all(|test| test.ignored));

    let rust = Cited::Rust { postgres: false };
    let postgres = Cited::Rust { postgres: true };
    for (job, path, cited, runs) in [
        ("test", "gateway/src/a.rs", &rust, true),
        ("test", "gateway/src/a.rs", &postgres, false),
        (
            "postgres-foundation-pg",
            "gateway/src/a.rs",
            &postgres,
            true,
        ),
        ("postgres-foundation-pg", "gateway/src/a.rs", &rust, false),
        ("security-coverage", "gateway/src/a.rs", &rust, true),
        ("security-coverage", "ggctl/src/a.rs", &rust, true),
        ("security-coverage", "gateway/tests/a.rs", &rust, false),
        ("security-coverage", "gateway-config/src/a.rs", &rust, false),
        ("ggctl", "gateway-config/src/a.rs", &rust, true),
        ("ggctl", "gateway/src/a.rs", &rust, false),
        ("fmt", "gateway/src/a.rs", &rust, false),
    ] {
        assert_eq!(job_runs(job, path, cited), runs, "{job} runs {path}");
    }
    let vitest = Cited::Script {
        path: "admin-ui/src/a.test.ts".to_owned(),
    };
    assert!(job_runs("admin-ui", "admin-ui/src/a.test.ts", &vitest));
    assert!(!job_runs("test", "admin-ui/src/a.test.ts", &vitest));
    let fmt = Cited::Job {
        job: "fmt".to_owned(),
    };
    assert!(job_runs("fmt", CI_WORKFLOW, &fmt));
    assert!(!job_runs("clippy", CI_WORKFLOW, &fmt));

    for spec in GATING_SCREENSHOT_SPECS {
        assert!(exists(spec) && !only_captures(spec), "{spec}");
    }
    assert!(only_captures(
        "admin-ui/tests/policy-studio.screenshot.spec.ts"
    ));
    assert!(!only_captures("admin-ui/tests/policy-studio-live.spec.ts"));
}

#[test]
fn every_cited_repo_path_exists() {
    let mut problems = Vec::new();
    for doc in DOCS {
        let text = read(doc);
        for span in backticked(&text) {
            if !PATH_PREFIXES.iter().any(|prefix| span.starts_with(prefix))
                || span.contains(['*', ' '])
            {
                continue;
            }
            let path = span.split('#').next().unwrap_or(span);
            let path = strip_line_suffix(path);
            if has_extension(path) && !exists(path) {
                problems.push(format!("{doc}: `{span}`: {path} does not exist"));
            }
        }
        let base = Path::new(doc).parent().unwrap_or(Path::new(""));
        for target in link_targets(&text) {
            if target.is_empty()
                || target.starts_with('#')
                || target.contains("://")
                || target.starts_with("mailto:")
            {
                continue;
            }
            let file = target.split('#').next().unwrap_or(target);
            if !repo_root().join(base).join(file).exists() {
                problems.push(format!("{doc}: link ({target}): {file} does not exist"));
            }
        }
    }
    assert_none("every_cited_repo_path_exists", &problems);
}

/// A path without a trailing `:N` or `:N-M` line reference.
fn strip_line_suffix(path: &str) -> &str {
    match path.rsplit_once(':') {
        Some((head, tail))
            if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit() || c == '-') =>
        {
            head
        }
        _ => path,
    }
}
