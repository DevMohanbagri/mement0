use anyhow::{Context, Result};
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct PathMatcher {
    set: GlobSet,
}

impl PathMatcher {
    pub fn new(patterns: &[String]) -> Result<Self> {
        let mut builder = GlobSetBuilder::new();
        for pat in patterns {
            let g = Glob::new(pat).with_context(|| format!("invalid glob pattern {:?}", pat))?;
            builder.add(g);
        }
        Ok(Self {
            set: builder.build()?,
        })
    }

    pub fn new_case_insensitive(patterns: &[String]) -> Result<Self> {
        let mut builder = GlobSetBuilder::new();
        for pat in patterns {
            let g = GlobBuilder::new(pat)
                .case_insensitive(true)
                .literal_separator(false)
                .build()
                .with_context(|| format!("invalid case-insensitive glob pattern {:?}", pat))?;
            builder.add(g);
        }
        Ok(Self {
            set: builder.build()?,
        })
    }

    pub fn is_match(&self, path: &Path) -> bool {
        self.set.is_match(path)
    }

    pub fn is_str_match(&self, text: &str) -> bool {
        self.set.is_match(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_ignore_globs() {
        let matcher = PathMatcher::new(&[
            "**/.git/objects/**".into(),
            "**/target/**".into(),
            "/proc/**".into(),
        ])
        .unwrap();

        assert!(matcher.is_match(Path::new("/home/dev/app/.git/objects/ab/1234")));
        assert!(matcher.is_match(Path::new("/home/dev/app/target/debug/bin")));
        assert!(matcher.is_match(Path::new("/proc/123/fd/1")));
        assert!(!matcher.is_match(Path::new("/home/dev/app/src/main.rs")));
    }

    #[test]
    fn case_insensitive_matcher_and_invalid_pattern_error() {
        let matcher = PathMatcher::new_case_insensitive(&[
            "*SECRET*".into(),
            "*API_KEY*".into(),
            "pass *".into(),
        ])
        .unwrap();

        assert!(matcher.is_str_match("export my_secret=123"));
        assert!(matcher.is_str_match("curl -H 'x-api_key: foo' https://a/b"));
        assert!(matcher.is_str_match("PASS show work/db"));
        assert!(!matcher.is_str_match("cargo test"));

        assert!(PathMatcher::new(&["[unclosed".into()]).is_err());
        assert!(PathMatcher::new_case_insensitive(&["[unclosed".into()]).is_err());
    }
}
