use std::env;
use std::path::Path;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    let value = stdout.trim_end_matches(['\r', '\n']);
    (!value.is_empty() && !value.contains(['\r', '\n'])).then(|| value.to_owned())
}

fn track_git_path(name: &str, watch_creation: bool) {
    // Let Git locate metadata for both ordinary checkouts and worktrees.
    if let Some(path) = git(&["rev-parse", "--git-path", name]) {
        let path = Path::new(&path);
        let watched = if watch_creation {
            // A new loose ref can shadow a packed ref without changing packed-refs.
            path.ancestors().find(|ancestor| ancestor.exists())
        } else {
            Some(path).filter(|path| path.is_file())
        };
        if let Some(watched) = watched {
            println!("cargo:rerun-if-changed={}", watched.display());
        }
    }
}

fn is_calendar_tag(tag: &str) -> bool {
    let Some(tag) = tag.strip_prefix('v') else {
        return false;
    };
    let parts: Vec<_> = tag.split('.').collect();
    matches!(parts.as_slice(), [year, month, day, run]
        if year.len() == 4 && month.len() == 2 && day.len() == 2 && !run.is_empty())
        && parts
            .iter()
            .all(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn exact_ref_oid(name: &str) -> Option<String> {
    git(&["show-ref", "--verify", "--hash", name])
}

fn build_revision() -> String {
    println!("cargo:rerun-if-env-changed=KEVI_RELEASE_TAG");
    track_git_path("HEAD", false);
    track_git_path("packed-refs", false);
    track_git_path("reftable/tables.list", false);
    if let Some(common_dir) = git(&["rev-parse", "--git-common-dir"]) {
        // Linked worktrees keep shared tags and branches in the common table.
        let table_list = Path::new(&common_dir).join("reftable/tables.list");
        if table_list.is_file() {
            println!("cargo:rerun-if-changed={}", table_list.display());
        }
    }
    if let Some(branch) = git(&["symbolic-ref", "--quiet", "HEAD"]) {
        track_git_path(&branch, true);
    }

    match env::var("KEVI_RELEASE_TAG") {
        Err(env::VarError::NotPresent) => exact_ref_oid("HEAD")
            .and_then(|oid| git(&["rev-parse", "--short=12", &oid]))
            .unwrap_or_else(|| "unknown".to_owned()),
        Err(env::VarError::NotUnicode(_)) => panic!("KEVI_RELEASE_TAG must be a calendar tag"),
        Ok(tag) => {
            assert!(
                is_calendar_tag(&tag),
                "KEVI_RELEASE_TAG must be a calendar tag"
            );
            let tag_ref = format!("refs/tags/{tag}");
            assert!(
                git(&["symbolic-ref", "--quiet", &tag_ref]).is_none(),
                "KEVI_RELEASE_TAG must name a direct tag ref"
            );
            track_git_path(&tag_ref, true);
            let tag_commit = exact_ref_oid(&tag_ref).and_then(|oid| {
                git(&[
                    "rev-parse",
                    "--verify",
                    "--end-of-options",
                    &format!("{oid}^{{commit}}"),
                ])
            });
            let head = exact_ref_oid("HEAD");
            assert!(
                matches!((tag_commit, head), (Some(tag), Some(head)) if tag == head),
                "KEVI_RELEASE_TAG must exist locally and point to HEAD"
            );
            tag
        }
    }
}

fn main() {
    println!("cargo:rustc-env=KEVI_REVISION={}", build_revision());

    // Build time (UTC, RFC3339)
    let build_time = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    println!("cargo:rustc-env=KEVI_BUILD_TIME={build_time}");

    // Target triple
    let target = env::var("TARGET").unwrap_or_else(|_| "unknown-target".to_string());
    println!("cargo:rustc-env=KEVI_TARGET={target}");

    // Feature flags summary
    let mut feats: Vec<&'static str> = Vec::new();
    if env::var("CARGO_FEATURE_MEMLOCK").is_ok() {
        feats.push("memlock");
    }
    let features = if feats.is_empty() {
        "default".to_string()
    } else {
        feats.join(",")
    };
    println!("cargo:rustc-env=KEVI_FEATURES={features}");
}
