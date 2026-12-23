use super::*;

const SECRET: &str = "secret-canary";

#[test]
fn text_and_base64_files_keep_their_exact_bytes() {
    let files = parse(
        r#"{"database-url":{"text":"postgresql://u:p@db/g\n"},"rate-limit.primary":{"base64":"AAH/"}}"#,
    )
    .expect("the document is valid");
    assert_eq!(files["database-url"], b"postgresql://u:p@db/g\n");
    assert_eq!(files["rate-limit.primary"], [0, 1, 255]);
}

#[test]
fn a_malformed_document_is_refused_without_quoting_it() {
    let too_many = format!(
        "{{{}}}",
        (0..=MAX_FILES)
            .map(|index| format!(r#""f{index}":{{"text":"{SECRET}"}}"#))
            .collect::<Vec<_>>()
            .join(",")
    );
    let too_large = format!(r#"{{"f":{{"text":"{}"}}}}"#, "x".repeat(MAX_FILE_BYTES + 1));
    let long_name = format!(r#"{{"{}":{{"text":"{SECRET}"}}}}"#, "n".repeat(65));
    for document in [
        "",
        SECRET,
        "{}",
        r#"["secret-canary"]"#,
        r#"{"f":"secret-canary"}"#,
        r#"{"f":{"secret-canary":"x"}}"#,
        r#"{"f":{"text":"secret-canary","base64":"AAH/"}}"#,
        r#"{"f":{"text":""}}"#,
        r#"{"f":{"base64":"secret-canary"}}"#,
        r#"{"f":{"text":"secret-canary"},"f":{"text":"secret-canary"}}"#,
        r#"{"":{"text":"secret-canary"}}"#,
        r#"{".hidden":{"text":"secret-canary"}}"#,
        r#"{"..":{"text":"secret-canary"}}"#,
        r#"{"a/b":{"text":"secret-canary"}}"#,
        r#"{"f":{"text":"secret-canary"}} trailing"#,
        &too_many,
        &too_large,
        &long_name,
    ] {
        let error = parse(document).expect_err("the document should be refused");
        assert_eq!(error.setting, GATEWAY_SECRET_FILES);
        assert!(!error.to_string().contains(SECRET), "{error}");
    }
}

#[cfg(unix)]
mod files_on_disk {
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt as _},
        path::PathBuf,
    };

    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "greengateway-secret-files-{}",
                uuid::Uuid::new_v4()
            ));
            fs::create_dir(&path).expect("scratch directory should create");
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path)
            .expect("path should exist")
            .permissions()
            .mode()
            & 0o777
    }

    fn one_file(contents: &str) -> Files {
        Files::from([("database-url".to_owned(), contents.as_bytes().to_vec())])
    }

    #[test]
    fn files_are_owner_only_and_a_later_start_replaces_them() {
        let scratch = Scratch::new();
        let directory = scratch.0.join("secrets");
        for contents in ["first", "second"] {
            platform::write(&directory, &one_file(contents)).expect("the write should succeed");
            let file = directory.join("database-url");
            assert_eq!(fs::read_to_string(&file).expect("readable"), contents);
            assert_eq!(mode(&file), 0o400);
            assert_eq!(mode(&directory), 0o700);
            assert_eq!(
                fs::read_dir(&directory).expect("listable").count(),
                1,
                "no staged file is left behind"
            );
        }
    }

    #[test]
    fn a_link_at_the_file_name_is_replaced_and_never_followed() {
        let scratch = Scratch::new();
        let directory = scratch.0.join("secrets");
        let outside = scratch.0.join("outside");
        fs::write(&outside, "untouched").expect("fixture should write");
        platform::write(&directory, &one_file("first")).expect("the write should succeed");
        let file = directory.join("database-url");
        fs::remove_file(&file).expect("fixture should remove");
        symlink(&outside, &file).expect("fixture should link");

        platform::write(&directory, &one_file("second")).expect("the write should succeed");
        assert_eq!(fs::read_to_string(&outside).expect("readable"), "untouched");
        assert!(!fs::symlink_metadata(&file).expect("exists").is_symlink());
        assert_eq!(fs::read_to_string(&file).expect("readable"), "second");
    }

    #[test]
    fn an_unsafe_directory_is_refused_and_nothing_is_written() {
        let scratch = Scratch::new();
        let open = scratch.0.join("open");
        fs::create_dir(&open).expect("fixture should create");
        fs::set_permissions(&open, fs::Permissions::from_mode(0o750)).expect("mode should set");
        let closed = scratch.0.join("closed");
        fs::create_dir(&closed).expect("fixture should create");
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).expect("mode should set");
        let link = scratch.0.join("link");
        symlink(&closed, &link).expect("fixture should link");
        let file = scratch.0.join("file");
        fs::write(&file, "x").expect("fixture should write");

        for directory in [
            open.clone(),
            link,
            file,
            scratch.0.join("missing/secrets"),
            PathBuf::from("relative"),
        ] {
            let error = platform::write(&directory, &one_file(SECRET))
                .expect_err("the directory should be refused");
            assert_eq!(error.setting, GATEWAY_SECRET_FILES_DIR);
        }
        for directory in [open, closed] {
            assert_eq!(fs::read_dir(directory).expect("listable").count(), 0);
        }
    }
}
