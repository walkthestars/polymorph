//! Environment scrubbing helpers for child processes.
//!
//! Centralizes secret-variable stripping so child processes inherit essential
//! runtime variables while excluding credentials and provider keys by default.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;

/// Exact uppercase environment variable names treated as secrets.
const SECRET_EXACT_NAMES: &[&str] = &[
    "API_KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PRIVATE_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "DOCKER_PASSWORD",
    "OPENAI_KEY",
    "ANTHROPIC_KEY",
    "GEMINI_KEY",
    "HF_TOKEN",
    "HUGGING_FACE_HUB_TOKEN",
    "POLYMORPH_LEDGER_SIGNING_KEY",
];

/// Uppercase environment variable suffixes treated as secrets.
const SECRET_SUFFIXES: &[&str] = &[
    "_API_KEY",
    "_TOKEN",
    "_SECRET",
    "_PASSWORD",
    "_PASSWD",
    "_PRIVATE_KEY",
    "_ACCESS_KEY",
    "_SECRET_KEY",
    "_AUTH_TOKEN",
    "_BEARER",
];

/// Uppercase environment variable prefixes treated as secrets.
const SECRET_PREFIXES: &[&str] = &[
    "AWS_",
    "AZURE_",
    "GCP_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "GOOGLE_API_",
    "DEEPSEEK_",
    "GROQ_",
    "OPENROUTER_",
    "ZAI_",
    "OPENCODE_",
    "XAI_",
    "MISTRAL_",
    "COHERE_",
    "TOGETHER_",
    "PERPLEXITY_",
    "FIREWORKS_",
];

/// Policy controlling which environment variables are stripped before spawning
/// a child process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvScrubPolicy {
    /// Additional variable names to strip (matched ASCII case-insensitively),
    /// for example custom names declared in provider configuration.
    pub extra_secret_vars: BTreeSet<String>,
    /// Trusted operator allowlist that overrides secret scrubbing.
    ///
    /// Matched ASCII case-insensitively on Windows and exact on Unix.
    pub passthrough: BTreeSet<String>,
}

impl EnvScrubPolicy {
    /// Create a policy from iterators of extra secret names and passthrough names.
    pub fn new<E, P, ES, PS>(extra_secret_vars: E, passthrough: P) -> Self
    where
        E: IntoIterator<Item = ES>,
        P: IntoIterator<Item = PS>,
        ES: Into<String>,
        PS: Into<String>,
    {
        Self {
            extra_secret_vars: extra_secret_vars.into_iter().map(Into::into).collect(),
            passthrough: passthrough.into_iter().map(Into::into).collect(),
        }
    }

    /// Add an additional secret variable name (matched ASCII case-insensitively).
    pub fn with_extra_secret(mut self, name: impl Into<String>) -> Self {
        self.extra_secret_vars.insert(name.into());
        self
    }

    /// Add a variable name to the passthrough allowlist.
    ///
    /// Matched ASCII case-insensitively on Windows and exact on Unix.
    pub fn with_passthrough(mut self, name: impl Into<String>) -> Self {
        self.passthrough.insert(name.into());
        self
    }

    /// Returns `true` if `name` matches any built-in secret rule or
    /// `extra_secret_vars` (ASCII case-insensitive).
    pub fn is_secret_name(&self, name: &str) -> bool {
        let upper = name.to_ascii_uppercase();
        if SECRET_EXACT_NAMES.contains(&upper.as_str()) {
            return true;
        }
        if SECRET_SUFFIXES.iter().any(|suffix| upper.ends_with(suffix)) {
            return true;
        }
        if SECRET_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
        {
            return true;
        }
        self.extra_secret_vars
            .iter()
            .any(|extra| extra.eq_ignore_ascii_case(name))
    }

    /// Returns `true` if `name` is explicitly allowed through by `passthrough`.
    ///
    /// On Windows, environment variable names are case-insensitive, so matching
    /// uses ASCII case-insensitive comparison. On Unix, matching is exact.
    pub fn is_passthrough(&self, name: &str) -> bool {
        if cfg!(windows) {
            self.passthrough
                .iter()
                .any(|entry| entry.eq_ignore_ascii_case(name))
        } else {
            self.passthrough.contains(name)
        }
    }

    /// Returns `true` if `name` should be removed from a child environment.
    pub fn should_strip(&self, name: &str) -> bool {
        self.is_secret_name(name) && !self.is_passthrough(name)
    }

    /// Filter an iterator of `(key, value)` environment pairs according to this policy.
    pub fn scrub_pairs(
        &self,
        env: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Vec<(OsString, OsString)> {
        env.into_iter()
            .filter(|(key, _)| !self.should_strip(&key.to_string_lossy()))
            .collect()
    }

    /// Return a cloned map with secret variables removed according to this policy.
    pub fn scrub_map(&self, env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        env.iter()
            .filter(|(key, _)| !self.should_strip(key))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    }

    /// Capture the current process environment with secret variables removed.
    pub fn scrub_current_env(&self) -> Vec<(OsString, OsString)> {
        self.scrub_pairs(std::env::vars_os())
    }

    /// Replace `cmd`'s environment with the scrubbed current process environment.
    pub fn apply_std(&self, cmd: &mut std::process::Command) {
        cmd.env_clear();
        cmd.envs(self.scrub_current_env());
    }

    /// Replace `cmd`'s environment with the scrubbed current process environment.
    pub fn apply_tokio(&self, cmd: &mut tokio::process::Command) {
        cmd.env_clear();
        cmd.envs(self.scrub_current_env());
    }
}

/// Apply [`EnvScrubPolicy::default`] to a [`std::process::Command`].
pub fn apply_default_std(cmd: &mut std::process::Command) {
    EnvScrubPolicy::default().apply_std(cmd);
}

/// Apply [`EnvScrubPolicy::default`] to a [`tokio::process::Command`].
pub fn apply_default_tokio(cmd: &mut tokio::process::Command) {
    EnvScrubPolicy::default().apply_tokio(cmd);
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct EnvVarGuard {
        key: String,
        previous: Option<OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self {
                key: key.to_string(),
                previous,
            }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => std::env::set_var(&self.key, value),
                None => std::env::remove_var(&self.key),
            }
        }
    }

    fn lock_env() -> tokio::sync::MutexGuard<'static, ()> {
        ENV_MUTEX.blocking_lock()
    }

    async fn lock_env_async() -> tokio::sync::MutexGuard<'static, ()> {
        ENV_MUTEX.lock().await
    }

    fn probe_env_std(cmd: &mut std::process::Command, var_name: &str) -> String {
        if cfg!(windows) {
            cmd.args([
                "/V:ON",
                "/C",
                &format!("if defined {var_name} (echo SET:!{var_name}!) else (echo UNSET)"),
            ]);
        } else {
            cmd.args([
                "-c",
                &format!("if [ -n \"${{{var_name}+x}}\" ]; then echo \"SET:${{{var_name}}}\"; else echo UNSET; fi"),
            ]);
        }
        let output = cmd.output().expect("child process should run");
        assert!(
            output.status.success(),
            "child exited with {:?}, stderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    async fn probe_env_tokio(cmd: &mut tokio::process::Command, var_name: &str) -> String {
        if cfg!(windows) {
            cmd.args([
                "/V:ON",
                "/C",
                &format!("if defined {var_name} (echo SET:!{var_name}!) else (echo UNSET)"),
            ]);
        } else {
            cmd.args([
                "-c",
                &format!("if [ -n \"${{{var_name}+x}}\" ]; then echo \"SET:${{{var_name}}}\"; else echo UNSET; fi"),
            ]);
        }
        let output = cmd.output().await.expect("tokio child process should run");
        assert!(
            output.status.success(),
            "tokio child exited with {:?}, stderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    fn shell_program() -> &'static str {
        if cfg!(windows) {
            "cmd"
        } else {
            "sh"
        }
    }

    #[test]
    fn matches_all_secret_suffixes() {
        let policy = EnvScrubPolicy::default();
        for suffix in SECRET_SUFFIXES {
            let name = format!("SERVICE{suffix}");
            assert!(policy.is_secret_name(&name), "expected secret: {name}");
            assert!(policy.should_strip(&name), "expected strip: {name}");
            let lower = name.to_ascii_lowercase();
            assert!(policy.is_secret_name(&lower), "expected secret: {lower}");
        }
    }

    #[test]
    fn matches_all_secret_exact_names() {
        let policy = EnvScrubPolicy::default();
        for exact in SECRET_EXACT_NAMES {
            assert!(policy.is_secret_name(exact), "expected secret: {exact}");
            assert!(policy.should_strip(exact), "expected strip: {exact}");
            let lower = exact.to_ascii_lowercase();
            assert!(policy.is_secret_name(&lower), "expected secret: {lower}");
        }
    }

    #[test]
    fn matches_all_secret_prefixes() {
        let policy = EnvScrubPolicy::default();
        for prefix in SECRET_PREFIXES {
            let name = format!("{prefix}CONFIG");
            assert!(policy.is_secret_name(&name), "expected secret: {name}");
            assert!(policy.should_strip(&name), "expected strip: {name}");
            let lower = name.to_ascii_lowercase();
            assert!(policy.is_secret_name(&lower), "expected secret: {lower}");
        }
    }

    #[test]
    fn matches_mixed_case_secret_names() {
        let policy = EnvScrubPolicy::default();
        for name in ["openai_api_key", "My_Custom_Secret", "aws_session_token"] {
            assert!(policy.is_secret_name(name), "expected secret: {name}");
            assert!(policy.should_strip(name), "expected strip: {name}");
        }
    }

    #[test]
    fn preserves_essential_runtime_vars() {
        let policy = EnvScrubPolicy::default();
        let essential = [
            "PATH",
            "PATHEXT",
            "SystemRoot",
            "SYSTEMDRIVE",
            "WINDIR",
            "COMSPEC",
            "INCLUDE",
            "LIB",
            "TEMP",
            "TMP",
            "TMPDIR",
            "HOME",
            "USERPROFILE",
            "HOMEDRIVE",
            "HOMEPATH",
            "APPDATA",
            "LOCALAPPDATA",
            "PROGRAMDATA",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "TERM",
            "LANG",
            "USER",
            "USERNAME",
            "SHELL",
            "PWD",
            "XDG_CONFIG_HOME",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
        ];
        for var in essential {
            assert!(
                !policy.is_secret_name(var),
                "essential var must not match secret rule: {var}"
            );
            assert!(
                !policy.should_strip(var),
                "essential var must not be stripped: {var}"
            );
        }
    }

    #[test]
    fn extra_secret_vars_match_case_insensitively() {
        let policy = EnvScrubPolicy::default().with_extra_secret("Custom_Cred_Field");
        assert!(policy.is_secret_name("Custom_Cred_Field"));
        assert!(policy.is_secret_name("custom_cred_field"));
        assert!(policy.is_secret_name("CUSTOM_CRED_FIELD"));
        assert!(!policy.is_secret_name("UNRELATED_FIELD"));
    }

    #[test]
    fn passthrough_overrides_secret_scrubbing() {
        let policy = EnvScrubPolicy::new(["CUSTOM_VAR"], ["OPENAI_API_KEY", "CUSTOM_VAR"]);
        assert!(policy.is_secret_name("OPENAI_API_KEY"));
        assert!(policy.is_passthrough("OPENAI_API_KEY"));
        assert!(!policy.should_strip("OPENAI_API_KEY"));
        assert!(policy.is_secret_name("CUSTOM_VAR"));
        assert!(!policy.should_strip("CUSTOM_VAR"));

        if cfg!(windows) {
            assert!(policy.is_passthrough("openai_api_key"));
            assert!(!policy.should_strip("openai_api_key"));
        } else {
            assert!(!policy.is_passthrough("openai_api_key"));
            assert!(policy.should_strip("openai_api_key"));
        }
    }

    #[test]
    fn scrub_pairs_and_scrub_map_filter_correctly() {
        let policy = EnvScrubPolicy::default()
            .with_extra_secret("MY_PROVIDER_AUTH")
            .with_passthrough("ALLOWED_API_KEY");

        let pairs = vec![
            (OsString::from("PATH"), OsString::from("/usr/bin")),
            (
                OsString::from("OPENAI_API_KEY"),
                OsString::from("redacted-test-val"),
            ),
            (
                OsString::from("MY_PROVIDER_AUTH"),
                OsString::from("redacted-test-val"),
            ),
            (
                OsString::from("ALLOWED_API_KEY"),
                OsString::from("redacted-test-val"),
            ),
            (OsString::from("HOME"), OsString::from("/opt/test-home")),
        ];
        let scrubbed_pairs = policy.scrub_pairs(pairs);
        let kept_keys: Vec<String> = scrubbed_pairs
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        assert_eq!(kept_keys, vec!["PATH", "ALLOWED_API_KEY", "HOME"]);

        let mut map = BTreeMap::new();
        map.insert("PATH".to_string(), "/usr/bin".to_string());
        map.insert("GITHUB_TOKEN".to_string(), "redacted-test-val".to_string());
        map.insert(
            "my_provider_auth".to_string(),
            "redacted-test-val".to_string(),
        );
        map.insert(
            "ALLOWED_API_KEY".to_string(),
            "redacted-test-val".to_string(),
        );
        let scrubbed_map = policy.scrub_map(&map);
        assert_eq!(scrubbed_map.len(), 2);
        assert!(scrubbed_map.contains_key("PATH"));
        assert!(scrubbed_map.contains_key("ALLOWED_API_KEY"));
    }

    #[test]
    fn apply_std_scrubs_secret_and_keeps_passthrough_and_runtime_vars() {
        let _lock = lock_env();
        let secret_key = "POLYMORPH_STD_TEST_SECRET_TOKEN";
        let extra_key = "POLYMORPH_STD_TEST_CUSTOM_ENTRY";
        let passthrough_key = "POLYMORPH_STD_TEST_PASS_API_KEY";

        let _g1 = EnvVarGuard::set(secret_key, "redacted-test-val");
        let _g2 = EnvVarGuard::set(extra_key, "redacted-test-val");
        let _g3 = EnvVarGuard::set(passthrough_key, "allowed-test-val");

        let policy = EnvScrubPolicy::default()
            .with_extra_secret(extra_key)
            .with_passthrough(passthrough_key);

        let mut cmd = std::process::Command::new(shell_program());
        policy.apply_std(&mut cmd);
        assert_eq!(probe_env_std(&mut cmd, secret_key), "UNSET");

        let mut cmd = std::process::Command::new(shell_program());
        policy.apply_std(&mut cmd);
        assert_eq!(probe_env_std(&mut cmd, extra_key), "UNSET");

        let mut cmd = std::process::Command::new(shell_program());
        policy.apply_std(&mut cmd);
        assert_eq!(
            probe_env_std(&mut cmd, passthrough_key),
            "SET:allowed-test-val"
        );

        let mut cmd = std::process::Command::new(shell_program());
        apply_default_std(&mut cmd);
        assert!(probe_env_std(&mut cmd, "PATH").starts_with("SET:"));

        let mut cmd = std::process::Command::new(shell_program());
        apply_default_std(&mut cmd);
        assert_eq!(probe_env_std(&mut cmd, secret_key), "UNSET");
    }

    #[tokio::test]
    async fn apply_tokio_scrubs_secret_and_keeps_passthrough_and_runtime_vars() {
        let _lock = lock_env_async().await;
        let secret_key = "POLYMORPH_TOKIO_TEST_SECRET_TOKEN";
        let extra_key = "POLYMORPH_TOKIO_TEST_CUSTOM_ENTRY";
        let passthrough_key = "POLYMORPH_TOKIO_TEST_PASS_API_KEY";

        let _g1 = EnvVarGuard::set(secret_key, "redacted-test-val");
        let _g2 = EnvVarGuard::set(extra_key, "redacted-test-val");
        let _g3 = EnvVarGuard::set(passthrough_key, "allowed-test-val");

        let policy = EnvScrubPolicy::default()
            .with_extra_secret(extra_key)
            .with_passthrough(passthrough_key);

        let mut cmd = tokio::process::Command::new(shell_program());
        policy.apply_tokio(&mut cmd);
        assert_eq!(probe_env_tokio(&mut cmd, secret_key).await, "UNSET");

        let mut cmd = tokio::process::Command::new(shell_program());
        policy.apply_tokio(&mut cmd);
        assert_eq!(probe_env_tokio(&mut cmd, extra_key).await, "UNSET");

        let mut cmd = tokio::process::Command::new(shell_program());
        policy.apply_tokio(&mut cmd);
        assert_eq!(
            probe_env_tokio(&mut cmd, passthrough_key).await,
            "SET:allowed-test-val"
        );

        let mut cmd = tokio::process::Command::new(shell_program());
        apply_default_tokio(&mut cmd);
        assert!(probe_env_tokio(&mut cmd, "PATH").await.starts_with("SET:"));

        let mut cmd = tokio::process::Command::new(shell_program());
        apply_default_tokio(&mut cmd);
        assert_eq!(probe_env_tokio(&mut cmd, secret_key).await, "UNSET");
    }
}
