//! Mapping an S3 region to a git ref, and git ref name validation.

use crate::bail;
use crate::error::Result;
use crate::repo::RefSpec;

/// Region rules:
/// * empty, `auto`, `us-east-1` (configurable) → the repository's default branch
/// * `refs/...` → that exact ref (e.g. `refs/data/xxx`)
/// * anything else → `refs/heads/<region>`
/// * Clients that only allow DNS-safe regions may write `/` as `--`
///   (e.g. `refs--data--xxx`, `feature--login`).
pub fn region_to_ref(region: &str, default_aliases: &[String]) -> Result<RefSpec> {
    let r = region.trim();
    if r.is_empty() || r == "HEAD" || default_aliases.iter().any(|a| a.eq_ignore_ascii_case(r)) {
        return Ok(RefSpec::Default);
    }
    let r = if !r.contains('/') && r.contains("--") {
        r.replace("--", "/")
    } else {
        r.to_string()
    };
    let full = if r.starts_with("refs/") {
        r
    } else {
        format!("refs/heads/{r}")
    };
    validate_ref(&full)?;
    Ok(RefSpec::Ref(full))
}

/// The rules of `git check-ref-format`.
pub fn validate_ref(name: &str) -> Result<()> {
    let bad = |why: &str| -> Result<()> { bail!(Invalid, "invalid ref name '{name}': {why}") };
    if !name.starts_with("refs/") || name.len() > 1024 {
        return bad("must start with refs/");
    }
    if name.ends_with('/') || name.ends_with('.') {
        return bad("cannot end with '/' or '.'");
    }
    if name.contains("..") || name.contains("@{") || name.contains("//") {
        return bad("contains '..', '@{' or '//'");
    }
    if name
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b" ~^:?*[\\".contains(&b))
    {
        return bad("contains a forbidden character");
    }
    for comp in name.split('/') {
        if comp.starts_with('.') || comp.ends_with(".lock") {
            return bad("a component starts with '.' or ends with '.lock'");
        }
    }
    if name.split('/').count() < 3 {
        return bad("must have at least one component after refs/<namespace>/");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> RefSpec {
        region_to_ref(s, &["auto".into(), "us-east-1".into()]).unwrap()
    }

    #[test]
    fn maps_regions() {
        assert_eq!(r("auto"), RefSpec::Default);
        assert_eq!(r("us-east-1"), RefSpec::Default);
        assert_eq!(r("master"), RefSpec::Ref("refs/heads/master".into()));
        assert_eq!(
            r("refs/heads/master"),
            RefSpec::Ref("refs/heads/master".into())
        );
        assert_eq!(r("refs/data/xxx"), RefSpec::Ref("refs/data/xxx".into()));
        assert_eq!(r("refs--data--xxx"), RefSpec::Ref("refs/data/xxx".into()));
        assert_eq!(r("feature/a"), RefSpec::Ref("refs/heads/feature/a".into()));
        assert_eq!(r("feature--a"), RefSpec::Ref("refs/heads/feature/a".into()));
        for bad in ["a..b", "a b", "refs/x", "x.lock", "a/.b", "a~1", "x/"] {
            assert!(region_to_ref(bad, &[]).is_err(), "{bad}");
        }
    }
}
