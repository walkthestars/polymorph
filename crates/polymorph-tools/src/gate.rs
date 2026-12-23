//! Permission gate: allow/deny lists over tool-call strings.
//!
//! Semantics (contract, tested): `deny` beats `allow` on the same prefix.
//! Matching is prefix-on-segments: rule `bash:rm` matches `bash:rm`,
//! `bash:rm -rf /`, and `bash:rm:forever`, but NOT `bash:rmrf`.
//! An empty allow-list means "allow all" (deny still applies).
//!
//! [`LayeredGate`] composes multiple [`Permissions`] layers conjunctively
//! (`[user, project, user_policy, system_policy]`): every layer must permit
//! a tool call. An empty `allow` on a layer enforces that layer's `deny` list
//! without widening lower layers, and clearing `deny` on a lower layer never
//! removes denies from higher or peer layers.
//!
//! For `bash:` calls, sub-commands are tokenized and normalized before rule
//! matching: unquoted chaining/pipes/subshells, `$(...)`, backticks, leading
//! `KEY=val` assignments, quotes/escapes, executable paths (basename), `git`
//! global flags, and common shell/interpreter wrappers are inspected
//! recursively. Note that `bash:` rules remain a best-effort guardrail, not an
//! OS sandbox.

use polymorph_core::config::Permissions;

/// Maximum recursion depth when unwrapping nested shells, subshells, and
/// wrapper commands.
const MAX_INSPECT_DEPTH: usize = 16;

/// Denied tool call.
#[derive(Debug, PartialEq, thiserror::Error)]
#[error("permission denied for tool call '{call}' (matched deny rule '{rule}')")]
pub struct Denied {
    pub call: String,
    pub rule: String,
}

/// Compiled single-layer gate. Cheap to clone; build once per session from config.
#[derive(Debug, Clone)]
pub struct Gate {
    allow: Vec<String>,
    deny: Vec<String>,
    narrowing_layers: Vec<Gate>,
}

impl Gate {
    pub fn new(allow: Vec<String>, deny: Vec<String>) -> Self {
        Self {
            allow,
            deny,
            narrowing_layers: Vec::new(),
        }
    }

    pub fn from_config(p: &Permissions) -> Self {
        Self::new(p.allow.clone(), p.deny.clone())
    }

    /// Build a conjunctive gate enforcing all permission layers.
    pub fn from_layers(layers: &[Permissions]) -> Self {
        LayeredGate::from_layers(layers).into_gate()
    }

    /// Add an additional narrowing layer that must also allow every call.
    pub fn with_layer(mut self, layer: Gate) -> Self {
        self.narrowing_layers.push(layer);
        self
    }

    /// Check `tool_call` against this gate and any attached narrowing layers.
    ///
    /// Allow-list open (no rules): everything not denied passes.
    pub fn check(&self, tool_call: &str) -> Result<(), Denied> {
        self.check_single(tool_call)?;
        for layer in &self.narrowing_layers {
            layer.check(tool_call)?;
        }
        Ok(())
    }

    fn check_single(&self, tool_call: &str) -> Result<(), Denied> {
        // Always check the raw call string first.
        for d in &self.deny {
            if rule_matches(d, tool_call) {
                return Err(Denied {
                    call: tool_call.into(),
                    rule: d.clone(),
                });
            }
        }

        let normalized_bash = tool_call
            .strip_prefix("bash:")
            .map(extract_normalized_bash_commands);

        if let Some(ref cmds) = normalized_bash {
            for cmd in cmds {
                let candidate = format!("bash:{cmd}");
                for d in &self.deny {
                    if bash_rule_matches(d, &candidate) {
                        return Err(Denied {
                            call: tool_call.into(),
                            rule: d.clone(),
                        });
                    }
                }
            }
        }

        if self.allow.is_empty() {
            return Ok(());
        }

        if let Some(ref cmds) = normalized_bash {
            if self.allow.iter().any(|a| a == "bash") {
                return Ok(());
            }
            // Specific `bash:...` allow rules require every extracted sub-command
            // to be allowed (preventing `cargo test && evil` smuggling).
            if cmds.is_empty() {
                return if self.allow.iter().any(|a| rule_matches(a, tool_call)) {
                    Ok(())
                } else {
                    Err(Denied {
                        call: tool_call.into(),
                        rule: String::new(),
                    })
                };
            }
            let all_allowed = cmds.iter().all(|cmd| {
                let candidate = format!("bash:{cmd}");
                self.allow.iter().any(|a| bash_rule_matches(a, &candidate))
            });
            return if all_allowed {
                Ok(())
            } else {
                Err(Denied {
                    call: tool_call.into(),
                    rule: String::new(),
                })
            };
        }

        if self.allow.iter().any(|a| rule_matches(a, tool_call)) {
            return Ok(());
        }
        Err(Denied {
            call: tool_call.into(),
            rule: String::new(), // denied by absence of allow, not by a rule
        })
    }
}

/// Conjunctive permission gate over ordered [`Permissions`] layers
/// (`[user, project, user_policy, system_policy]`).
///
/// Every layer must permit a tool call. An empty slice fails closed.
#[derive(Debug, Clone)]
pub struct LayeredGate {
    layers: Vec<Gate>,
}

impl LayeredGate {
    pub fn from_layers(layers: &[Permissions]) -> Self {
        Self {
            layers: layers.iter().map(Gate::from_config).collect(),
        }
    }

    pub fn new(layers: Vec<Gate>) -> Self {
        Self { layers }
    }

    pub fn layers(&self) -> &[Gate] {
        &self.layers
    }

    pub fn len(&self) -> usize {
        self.layers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }

    /// Evaluate `tool_call` conjunctively across all layers.
    pub fn check(&self, tool_call: &str) -> Result<(), Denied> {
        if self.layers.is_empty() {
            return Err(Denied {
                call: tool_call.into(),
                rule: String::new(),
            });
        }
        for layer in &self.layers {
            layer.check(tool_call)?;
        }
        Ok(())
    }

    /// Convert into a [`Gate`] preserving conjunctive layer enforcement for
    /// call sites expecting `Gate`.
    pub fn into_gate(mut self) -> Gate {
        if self.layers.is_empty() {
            return Gate::new(vec!["__deny_all_empty_layers__".into()], Vec::new());
        }
        let mut base = self.layers.remove(0);
        base.narrowing_layers.extend(self.layers);
        base
    }
}

fn rule_matches(rule: &str, call: &str) -> bool {
    call == rule || call.starts_with(&format!("{rule}:")) || call.starts_with(&format!("{rule} "))
}

/// Match a permission rule against a normalized `bash:` candidate string.
///
/// Uses ASCII case-insensitive comparison for the `bash:` command payload so
/// Windows built-ins and executables (`Remove-Item`, `DEL`, `RM`) cannot bypass
/// deny rules via case variation.
fn bash_rule_matches(rule: &str, call: &str) -> bool {
    let Some(rule_cmd) = rule.strip_prefix("bash:") else {
        return rule_matches(rule, call);
    };
    let Some(call_cmd) = call.strip_prefix("bash:") else {
        return false;
    };
    let rule_norm = rule_cmd.trim().to_ascii_lowercase();
    let call_norm = call_cmd.trim().to_ascii_lowercase();
    if rule_norm.is_empty() {
        return false;
    }
    call_norm == rule_norm
        || call_norm
            .strip_prefix(&rule_norm)
            .is_some_and(|rest| rest.starts_with(':') || rest.starts_with(' '))
}

/// Extract normalized command strings from a shell command line for `bash:`
/// gate evaluation.
pub fn extract_normalized_bash_commands(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    inspect_command_string(raw, 0, &mut out);
    out
}

fn inspect_command_string(raw: &str, depth: usize, out: &mut Vec<String>) {
    if depth > MAX_INSPECT_DEPTH {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
        return;
    }

    let (segments, nested_subs) = split_shell_segments_and_subs(raw);
    for sub in nested_subs {
        inspect_command_string(&sub, depth + 1, out);
    }

    for seg in segments {
        let tokens = tokenize_shell_segment(&seg);
        if tokens.is_empty() {
            continue;
        }
        inspect_tokens(&tokens, depth, out);
    }
}

/// Split a shell command string on unquoted operators (`&&`, `||`, `;`, `|`,
/// `\n`, `&`, `(`, `)`) while collecting nested `$(...)` and backtick command
/// substitutions (including those inside double quotes).
fn split_shell_segments_and_subs(input: &str) -> (Vec<String>, Vec<String>) {
    let chars: Vec<char> = input.chars().collect();
    let n = chars.len();
    let mut i = 0;
    let mut cur = String::new();
    let mut segments = Vec::new();
    let mut subs = Vec::new();
    let mut in_single = false;
    let mut in_double = false;

    let flush = |cur: &mut String, segments: &mut Vec<String>| {
        let s = cur.trim();
        if !s.is_empty() {
            segments.push(s.to_string());
        }
        cur.clear();
    };

    while i < n {
        let ch = chars[i];

        if in_single {
            cur.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }

        if ch == '\\' && i + 1 < n {
            cur.push(ch);
            cur.push(chars[i + 1]);
            i += 2;
            continue;
        }

        if ch == '\'' && !in_double {
            in_single = true;
            cur.push(ch);
            i += 1;
            continue;
        }

        if ch == '"' {
            in_double = !in_double;
            cur.push(ch);
            i += 1;
            continue;
        }

        // Command substitutions execute inside double quotes as well as unquoted.
        if ch == '$' && i + 1 < n && chars[i + 1] == '(' {
            let (inner, next_idx) = extract_paren_group(&chars, i + 2);
            if !inner.trim().is_empty() {
                subs.push(inner);
            }
            cur.push_str("$(sub)");
            i = next_idx;
            continue;
        }

        if ch == '`' {
            let (inner, next_idx) = extract_backtick_group(&chars, i + 1);
            if !inner.trim().is_empty() {
                subs.push(inner);
            }
            cur.push_str("`sub`");
            i = next_idx;
            continue;
        }

        if !in_double {
            // Preserve redirection operators containing `&` or `|` (`2>&1`, `<&0`,
            // `&>log`, `&>>log`, `>|file`) inside the current segment instead of
            // splitting them as command separators.
            if (ch == '>' && i + 1 < n && matches!(chars[i + 1], '&' | '|'))
                || (ch == '<' && i + 1 < n && chars[i + 1] == '&')
                || (ch == '&' && i + 1 < n && chars[i + 1] == '>')
            {
                cur.push(ch);
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if ((ch == '&' || ch == '|') && i + 1 < n && chars[i + 1] == ch)
                || (ch == '|' && i + 1 < n && chars[i + 1] == '&')
            {
                flush(&mut cur, &mut segments);
                i += 2;
                continue;
            }
            if matches!(ch, ';' | '|' | '&' | '\n' | '\r' | '(' | ')') {
                flush(&mut cur, &mut segments);
                i += 1;
                continue;
            }
        }

        cur.push(ch);
        i += 1;
    }

    flush(&mut cur, &mut segments);
    (segments, subs)
}

fn extract_paren_group(chars: &[char], start: usize) -> (String, usize) {
    let mut i = start;
    let n = chars.len();
    let mut depth = 1usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut out = String::new();

    while i < n {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '\\' && i + 1 < n {
            out.push(ch);
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = !in_double;
            out.push(ch);
            i += 1;
            continue;
        }
        if !in_double {
            if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
                if depth == 0 {
                    return (out, i + 1);
                }
            }
        }
        out.push(ch);
        i += 1;
    }
    (out, n)
}

fn extract_backtick_group(chars: &[char], start: usize) -> (String, usize) {
    let mut i = start;
    let n = chars.len();
    let mut out = String::new();

    while i < n {
        let ch = chars[i];
        if ch == '\\' && i + 1 < n {
            let next = chars[i + 1];
            if next == '`' || next == '\\' || next == '$' {
                out.push(next);
            } else {
                out.push(ch);
                out.push(next);
            }
            i += 2;
            continue;
        }
        if ch == '`' {
            return (out, i + 1);
        }
        out.push(ch);
        i += 1;
    }
    (out, n)
}

/// Tokenize one shell segment, stripping quotes and backslash escapes.
fn tokenize_shell_segment(seg: &str) -> Vec<String> {
    let chars: Vec<char> = seg.chars().collect();
    let n = chars.len();
    let mut i = 0;
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut has_token = false;
    let mut in_single = false;
    let mut in_double = false;

    while i < n {
        let ch = chars[i];

        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            has_token = true;
            i += 1;
            continue;
        }

        if in_double {
            if ch == '"' {
                in_double = false;
                i += 1;
                continue;
            }
            if ch == '\\' && i + 1 < n {
                let next = chars[i + 1];
                if matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                    if next != '\n' {
                        cur.push(next);
                    }
                    i += 2;
                    continue;
                }
            }
            cur.push(ch);
            has_token = true;
            i += 1;
            continue;
        }

        if ch.is_whitespace() {
            if has_token {
                tokens.push(std::mem::take(&mut cur));
                has_token = false;
            }
            i += 1;
            continue;
        }

        if ch == '\'' {
            in_single = true;
            has_token = true;
            i += 1;
            continue;
        }

        if ch == '"' {
            in_double = true;
            has_token = true;
            i += 1;
            continue;
        }

        if ch == '\\' && i + 1 < n {
            // Preserve Windows drive/UNC path separators (e.g. `C:\Windows\System32\cmd.exe`)
            // while unescaping POSIX-escaped executable characters like `r\m` or `\/bin\/rm`.
            let next = chars[i + 1];
            let bytes = cur.as_bytes();
            let looks_like_win_path =
                (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
                    || bytes.starts_with(b"\\\\")
                    || next == '\\';
            if next == '\n' {
                i += 2;
                continue;
            }
            if looks_like_win_path && next != '"' && next != '\'' && !next.is_whitespace() {
                cur.push('\\');
                cur.push(next);
            } else {
                cur.push(next);
            }
            has_token = true;
            i += 2;
            continue;
        }

        cur.push(ch);
        has_token = true;
        i += 1;
    }

    if has_token {
        tokens.push(cur);
    }

    tokens
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn normalize_exe_basename(token: &str) -> String {
    let base = token
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(token)
        .trim_matches('"')
        .trim_matches('\'');
    let lower = base.to_ascii_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".com"] {
        if let Some(stem) = lower.strip_suffix(ext) {
            if !stem.is_empty() {
                return stem.to_string();
            }
        }
    }
    lower
}

fn is_leading_shell_keyword(token: &str) -> bool {
    matches!(
        token,
        "{" | "}"
            | "!"
            | "--"
            | "if"
            | "then"
            | "elif"
            | "else"
            | "fi"
            | "while"
            | "until"
            | "for"
            | "do"
            | "done"
            | "case"
            | "in"
            | "esac"
            | "coproc"
    )
}

/// Return how many leading tokens constitute a shell redirection (0 = none,
/// 1 = redirection with attached target such as `2>/dev/null` or `</dev/null`,
/// 2 = standalone operator such as `<` or `>` followed by a target token).
fn leading_redirection_skip(token: &str) -> usize {
    let rest = token.trim_start_matches(|c: char| c.is_ascii_digit());
    const OPS: &[&str] = &[
        "&>>", "&>", "<<<", ">>&", ">&", "<&", ">|", ">>", "<<", "<>", ">", "<",
    ];
    for op in OPS {
        if let Some(after) = rest.strip_prefix(op) {
            return if after.is_empty() { 2 } else { 1 };
        }
    }
    0
}

fn inspect_tokens(tokens: &[String], depth: usize, out: &mut Vec<String>) {
    let mut idx = 0;
    while idx < tokens.len() {
        let tok = tokens[idx].as_str();
        if is_env_assignment(tok) || is_leading_shell_keyword(tok) {
            idx += 1;
            continue;
        }
        let redir_skip = leading_redirection_skip(tok);
        if redir_skip > 0 {
            idx += redir_skip;
            continue;
        }
        break;
    }
    if idx >= tokens.len() {
        return;
    }

    let raw_exe = &tokens[idx];
    let exe = normalize_exe_basename(raw_exe);
    let args = &tokens[idx + 1..];

    if exe.is_empty() {
        return;
    }

    // Emit normalized command form (git global flags stripped when exe == "git").
    if exe == "git" {
        let (normalized_git, alias_cmds) = normalize_git_invocation(args);
        out.push(normalized_git);
        if depth < MAX_INSPECT_DEPTH {
            for alias_cmd in alias_cmds {
                inspect_command_string(&alias_cmd, depth + 1, out);
            }
        }
        return;
    }

    let mut normalized = Vec::with_capacity(args.len() + 1);
    normalized.push(exe.clone());
    normalized.extend(args.iter().cloned());
    out.push(normalized.join(" "));

    if depth >= MAX_INSPECT_DEPTH {
        return;
    }

    // Recursive wrapper inspection.
    match exe.as_str() {
        "env" => inspect_env_wrapper(args, depth + 1, out),
        "command" => inspect_command_wrapper(args, depth + 1, out),
        "exec" | "nohup" | "setsid" | "builtin" | "time" => {
            inspect_simple_prefix_wrapper(&exe, args, depth + 1, out);
        }
        "sudo" => inspect_sudo_wrapper(args, depth + 1, out),
        "nice" => inspect_nice_wrapper(args, depth + 1, out),
        "timeout" => inspect_timeout_wrapper(args, depth + 1, out),
        "xargs" => inspect_xargs_wrapper(args, depth + 1, out),
        "eval" => {
            if !args.is_empty() {
                inspect_command_string(&args.join(" "), depth + 1, out);
            }
        }
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" => {
            inspect_posix_shell_wrapper(args, depth + 1, out);
        }
        "cmd" => inspect_cmd_wrapper(args, depth + 1, out),
        "pwsh" | "powershell" => inspect_powershell_wrapper(args, depth + 1, out),
        "python" | "python3" | "python2" | "py" => {
            inspect_interpreter_wrapper(args, &["-c"], depth + 1, out);
        }
        "node" | "nodejs" | "bun" | "deno" | "perl" | "ruby" => {
            inspect_interpreter_wrapper(args, &["-e", "--eval"], depth + 1, out);
        }
        _ => {}
    }
}

fn normalize_git_invocation(args: &[String]) -> (String, Vec<String>) {
    normalize_git_invocation_inner(args, &[], 0)
}

fn normalize_git_invocation_inner(
    args: &[String],
    inherited_aliases: &[(String, String)],
    alias_depth: usize,
) -> (String, Vec<String>) {
    let mut i = 0;
    let mut side_cmds = Vec::new();
    let mut aliases: Vec<(String, String)> = inherited_aliases.to_vec();
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a == "-C"
            || a == "--git-dir"
            || a == "--work-tree"
            || a == "--namespace"
            || a == "--super-prefix"
            || a == "--config-env"
            || a == "--attr-source"
        {
            i += 2;
            continue;
        }
        if a == "-c" {
            if let Some(spec) = args.get(i + 1) {
                extract_git_config_sink(spec, &mut side_cmds, &mut aliases);
            }
            i += 2;
            continue;
        }
        if let Some(spec) = a.strip_prefix("-c") {
            extract_git_config_sink(spec, &mut side_cmds, &mut aliases);
            i += 1;
            continue;
        }
        if a.starts_with("-C")
            || a.starts_with("--git-dir=")
            || a.starts_with("--work-tree=")
            || a.starts_with("--exec-path=")
            || a.starts_with("--namespace=")
            || a.starts_with("--super-prefix=")
            || a.starts_with("--config-env=")
            || a.starts_with("--attr-source=")
        {
            i += 1;
            continue;
        }
        if matches!(
            a,
            "-p" | "--paginate"
                | "-P"
                | "--no-pager"
                | "--no-replace-objects"
                | "--bare"
                | "--literal-pathspecs"
                | "--glob-pathspecs"
                | "--noglob-pathspecs"
                | "--icase-pathspecs"
                | "--no-optional-locks"
                | "--no-lazy-fetch"
                | "--no-advice"
                | "--exec-path"
        ) {
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }

    if i >= args.len() {
        return ("git".to_string(), side_cmds);
    }

    let subcmd = args[i].to_ascii_lowercase();
    if alias_depth < MAX_INSPECT_DEPTH {
        if let Some((_, alias_val)) = aliases.iter().rev().find(|(k, _)| k == &subcmd) {
            let mut expanded_args = tokenize_shell_segment(alias_val);
            if !expanded_args.is_empty() {
                expanded_args.extend(args[i + 1..].iter().cloned());
                let (norm, nested_cmds) =
                    normalize_git_invocation_inner(&expanded_args, &aliases, alias_depth + 1);
                side_cmds.extend(nested_cmds);
                return (norm, side_cmds);
            }
        }
    }

    let mut parts = Vec::with_capacity(args.len() - i + 1);
    parts.push("git".to_string());
    parts.push(subcmd);
    for rest in &args[i + 1..] {
        parts.push(rest.clone());
    }
    (parts.join(" "), side_cmds)
}

fn is_exec_git_config_key(key: &str) -> bool {
    if matches!(
        key,
        "core.fsmonitor"
            | "core.sshcommand"
            | "core.pager"
            | "core.editor"
            | "core.askpass"
            | "sequence.editor"
            | "diff.external"
            | "credential.helper"
            | "core.hookspath"
    ) {
        return true;
    }
    let parts: Vec<&str> = key.split('.').collect();
    if parts.len() == 2 {
        return parts[0] == "pager";
    }
    if parts.len() < 3 {
        return false;
    }
    let section = parts[0];
    let var = parts[parts.len() - 1];
    matches!(
        (section, var),
        ("filter", "clean" | "smudge" | "process")
            | ("diff", "textconv" | "command")
            | ("merge", "driver")
            | ("trailer", "cmd" | "command")
            | ("difftool", "cmd")
            | ("mergetool", "cmd")
            | ("browser", "cmd")
    )
}

fn extract_git_config_sink(
    spec: &str,
    side_cmds: &mut Vec<String>,
    aliases: &mut Vec<(String, String)>,
) {
    let Some((raw_key, raw_val)) = spec.split_once('=') else {
        return;
    };
    let key = raw_key.trim().to_ascii_lowercase();
    let val = raw_val.trim();
    if val.is_empty() {
        return;
    }
    if let Some(alias_name) = key.strip_prefix("alias.") {
        if let Some(shell_cmd) = val.strip_prefix('!') {
            let shell_cmd = shell_cmd.trim();
            if !shell_cmd.is_empty() {
                side_cmds.push(shell_cmd.to_string());
            }
        } else if !alias_name.is_empty() {
            aliases.push((alias_name.to_string(), val.to_string()));
        }
        return;
    }
    if is_exec_git_config_key(&key) {
        if matches!(val.to_ascii_lowercase().as_str(), "true" | "false") {
            return;
        }
        let cmd = val.strip_prefix('!').map(str::trim).unwrap_or(val);
        if !cmd.is_empty() {
            side_cmds.push(cmd.to_string());
        }
    }
}

fn inspect_env_wrapper(args: &[String], depth: usize, out: &mut Vec<String>) {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a == "-S" || a == "--split-string" {
            if let Some(s) = args.get(i + 1) {
                inspect_command_string(s, depth, out);
            }
            i += 2;
            continue;
        }
        if let Some(s) = a.strip_prefix("--split-string=") {
            inspect_command_string(s, depth, out);
            i += 1;
            continue;
        }
        if let Some(s) = a.strip_prefix("-S") {
            if !s.is_empty() {
                inspect_command_string(s, depth, out);
                i += 1;
                continue;
            }
        }
        if matches!(a, "-u" | "--unset" | "-C" | "--chdir" | "-a" | "--argv0") {
            i += 2;
            continue;
        }
        if a.starts_with('-') || is_env_assignment(a) {
            i += 1;
            continue;
        }
        break;
    }
    if i < args.len() {
        inspect_tokens(&args[i..], depth, out);
    }
}

fn inspect_command_wrapper(args: &[String], depth: usize, out: &mut Vec<String>) {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a == "-v" || a == "-V" {
            return;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    if i < args.len() {
        inspect_tokens(&args[i..], depth, out);
    }
}

fn inspect_simple_prefix_wrapper(exe: &str, args: &[String], depth: usize, out: &mut Vec<String>) {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if exe == "exec" && a == "-a" {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    if i < args.len() {
        inspect_tokens(&args[i..], depth, out);
    }
}

fn inspect_sudo_wrapper(args: &[String], depth: usize, out: &mut Vec<String>) {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if matches!(
            a,
            "-u" | "--user"
                | "-g"
                | "--group"
                | "-C"
                | "--close-from"
                | "-D"
                | "--chdir"
                | "-R"
                | "--chroot"
                | "-p"
                | "--prompt"
                | "-r"
                | "--role"
                | "-t"
                | "--type"
                | "-h"
                | "--host"
                | "-U"
                | "--other-user"
        ) {
            i += 2;
            continue;
        }
        if a.starts_with('-') || is_env_assignment(a) {
            i += 1;
            continue;
        }
        break;
    }
    if i < args.len() {
        inspect_tokens(&args[i..], depth, out);
    }
}

fn inspect_nice_wrapper(args: &[String], depth: usize, out: &mut Vec<String>) {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a == "-n" || a == "--adjustment" {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    if i < args.len() {
        inspect_tokens(&args[i..], depth, out);
    }
}

fn inspect_timeout_wrapper(args: &[String], depth: usize, out: &mut Vec<String>) {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a == "-k" || a == "--kill-after" || a == "-s" || a == "--signal" {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    // Skip the duration positional argument.
    if i + 1 < args.len() {
        inspect_tokens(&args[i + 1..], depth, out);
    }
}

fn inspect_xargs_wrapper(args: &[String], depth: usize, out: &mut Vec<String>) {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        // Only flags that take a mandatory separate operand advance by 2;
        // GNU optional-arg flags (`-l`, `-e`, `--replace`, `--eof`) only bind
        // an argument when attached (`--replace={}`, `--eof=STOP`), so they
        // fall through to the `starts_with('-')` single-token skip below.
        if matches!(
            a,
            "-I" | "-L"
                | "-n"
                | "-P"
                | "-s"
                | "-d"
                | "-a"
                | "-E"
                | "--max-args"
                | "--max-lines"
                | "--max-procs"
                | "--max-chars"
                | "--delimiter"
                | "--arg-file"
                | "--process-slot-var"
        ) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    if i < args.len() {
        inspect_tokens(&args[i..], depth, out);
    }
}

fn inspect_posix_shell_wrapper(args: &[String], depth: usize, out: &mut Vec<String>) {
    let mut i = 0;
    let mut saw_c = false;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a == "-c" {
            saw_c = true;
            i += 1;
            continue;
        }
        if matches!(a, "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file") {
            i += 2;
            continue;
        }
        if a.starts_with('-') && !a.starts_with("--") && a.len() > 2 && a[1..].contains('c') {
            if let Some(rest) = a.strip_prefix("-c") {
                if !rest.chars().all(|c| c.is_ascii_alphabetic()) {
                    inspect_command_string(rest, depth, out);
                    return;
                }
            }
            saw_c = true;
            i += 1;
            continue;
        }
        if !a.starts_with('-') && !a.starts_with('+') {
            break;
        }
        i += 1;
    }
    if saw_c {
        if let Some(script) = args.get(i) {
            inspect_command_string(script, depth, out);
        }
    }
}

fn inspect_cmd_wrapper(args: &[String], depth: usize, out: &mut Vec<String>) {
    for (i, a) in args.iter().enumerate() {
        let lower = a.to_ascii_lowercase();
        if matches!(lower.as_str(), "/c" | "/k" | "/r") {
            let tail = &args[i + 1..];
            if !tail.is_empty() {
                inspect_command_string(&tail.join(" "), depth, out);
            }
            return;
        }
        // Handle fused `/c<cmd>` forms (e.g. `cmd /cdel foo`).
        if (lower.starts_with("/c") || lower.starts_with("/k")) && a.len() > 2 {
            let rest = &a[2..];
            let mut combined = vec![rest.to_string()];
            combined.extend(args[i + 1..].iter().cloned());
            inspect_command_string(&combined.join(" "), depth, out);
            return;
        }
    }
}

fn inspect_powershell_wrapper(args: &[String], depth: usize, out: &mut Vec<String>) {
    let mut i = 0;
    while i < args.len() {
        let lower = args[i].to_ascii_lowercase();
        if matches!(lower.as_str(), "-c" | "-command" | "/c" | "/command") {
            let tail = &args[i + 1..];
            if !tail.is_empty() {
                inspect_command_string(&tail.join(" "), depth, out);
            }
            return;
        }
        if let Some(plen) = ["-command:", "-c:", "/command:", "/c:"]
            .iter()
            .find(|p| lower.starts_with(*p))
            .map(|p| p.len())
        {
            let mut combined = vec![args[i][plen..].to_string()];
            combined.extend(args[i + 1..].iter().cloned());
            inspect_command_string(&combined.join(" "), depth, out);
            return;
        }
        if matches!(
            lower.as_str(),
            "-executionpolicy" | "-ep" | "-windowstyle" | "-w" | "-inputformat" | "-outputformat"
        ) {
            i += 2;
            continue;
        }
        if lower.starts_with('-') || lower.starts_with('/') {
            i += 1;
            continue;
        }
        // PowerShell treats the first bare positional after flags as a command.
        inspect_command_string(&args[i..].join(" "), depth, out);
        return;
    }
}

/// Inspect inline script strings passed to interpreters (`python -c`, `node -e`,
/// etc.) for shell execution calls and argv lists.
fn inspect_interpreter_wrapper(
    args: &[String],
    flags: &[&str],
    depth: usize,
    out: &mut Vec<String>,
) {
    for (i, a) in args.iter().enumerate() {
        for flag in flags {
            let inline_code = if a == flag {
                args.get(i + 1).map(String::as_str)
            } else if flag.starts_with("--") {
                a.strip_prefix(flag).and_then(|r| r.strip_prefix('='))
            } else if flag.len() == 2 {
                a.strip_prefix(flag).filter(|r| !r.is_empty())
            } else {
                None
            };
            if let Some(code) = inline_code {
                for extracted in extract_script_exec_commands(code) {
                    inspect_command_string(&extracted, depth, out);
                }
                return;
            }
        }
    }
}

fn extract_script_exec_commands(code: &str) -> Vec<String> {
    const CALL_MARKERS: &[(&str, bool)] = &[
        ("os.system", false),
        ("os.popen", false),
        ("subprocess.run", false),
        ("subprocess.call", false),
        ("subprocess.popen", false),
        ("subprocess.check_output", false),
        ("subprocess.check_call", false),
        ("execsync", false),
        ("execfilesync", true),
        ("spawnsync", true),
        ("exec", false),
        ("spawn", true),
        ("system", false),
    ];
    let lower = code.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut found = Vec::new();
    for &(marker, multi_arg) in CALL_MARKERS {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(marker) {
            let start = search_from + rel;
            let after_marker = start + marker.len();
            let prev_is_ident = start > 0 && {
                let b = lower_bytes[start - 1];
                b.is_ascii_alphanumeric() || b == b'_'
            };
            search_from = after_marker;
            if prev_is_ident {
                continue;
            }
            let ws_len = lower[after_marker..]
                .find(|c: char| !c.is_whitespace())
                .unwrap_or(lower.len() - after_marker);
            let paren_pos = after_marker + ws_len;
            if lower_bytes.get(paren_pos) != Some(&b'(') {
                continue;
            }
            let arg_start = paren_pos + 1;
            if let Some(arg_slice) = extract_balanced_call_args(&code[arg_start..]) {
                let trimmed = arg_slice.trim_start();
                if let Some(open) = trimmed.chars().next().filter(|c| matches!(c, '[' | '(')) {
                    let close = if open == '[' { ']' } else { ')' };
                    let seq_slice =
                        extract_balanced_pair(&trimmed[1..], open, close).unwrap_or(&trimmed[1..]);
                    let strings = extract_quoted_literals(seq_slice);
                    if !strings.is_empty() {
                        found.push(strings.join(" "));
                    }
                } else if multi_arg {
                    if let Some((first, after_first)) = extract_first_quoted_literal(trimmed) {
                        let tail = after_first.trim_start();
                        if let Some(after_comma) = tail.strip_prefix(',') {
                            let arg2 = after_comma.trim_start();
                            if let Some(open) =
                                arg2.chars().next().filter(|c| matches!(c, '[' | '('))
                            {
                                let close = if open == '[' { ']' } else { ')' };
                                let seq_slice = extract_balanced_pair(&arg2[1..], open, close)
                                    .unwrap_or(&arg2[1..]);
                                let mut parts = vec![first];
                                parts.extend(extract_quoted_literals(seq_slice));
                                found.push(parts.join(" "));
                                continue;
                            }
                        }
                        found.push(first);
                    }
                } else {
                    let strings = extract_quoted_literals(arg_slice);
                    if !strings.is_empty() {
                        found.push(strings[0].clone());
                    }
                }
            }
        }
    }
    found
}

fn extract_balanced_pair(s: &str, open: char, close: char) -> Option<&str> {
    let mut depth = 1usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(q) = in_quote {
            if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        if matches!(ch, '\'' | '"' | '`') {
            in_quote = Some(ch);
        } else if ch == open {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth == 0 {
                return Some(&s[..idx]);
            }
        }
    }
    None
}

fn extract_balanced_call_args(s: &str) -> Option<&str> {
    extract_balanced_pair(s, '(', ')')
}

fn extract_first_quoted_literal(s: &str) -> Option<(String, &str)> {
    let mut chars = s.char_indices();
    while let Some((_, ch)) = chars.next() {
        if matches!(ch, '\'' | '"' | '`') {
            let q = ch;
            let mut val = String::new();
            let mut escaped = false;
            for (end_idx, c) in chars.by_ref() {
                if escaped {
                    val.push(c);
                    escaped = false;
                    continue;
                }
                if c == '\\' {
                    escaped = true;
                    continue;
                }
                if c == q {
                    let rest = &s[end_idx + c.len_utf8()..];
                    return (!val.trim().is_empty()).then_some((val, rest));
                }
                val.push(c);
            }
            return None;
        }
    }
    None
}

fn extract_quoted_literals(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    let mut i = 0;
    while i < n {
        let ch = chars[i];
        if matches!(ch, '\'' | '"' | '`') {
            let q = ch;
            i += 1;
            let mut val = String::new();
            while i < n {
                let c = chars[i];
                if c == '\\' && i + 1 < n {
                    val.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if c == q {
                    i += 1;
                    break;
                }
                val.push(c);
                i += 1;
            }
            if !val.trim().is_empty() {
                out.push(val);
            }
            continue;
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate() -> Gate {
        Gate::new(vec!["bash".into(), "read".into()], vec!["bash:rm".into()])
    }

    #[test]
    fn deny_beats_allow() {
        assert!(gate().check("bash:rm -rf /").is_err());
        assert!(gate().check("bash:ls").is_ok());
    }

    #[test]
    fn no_prefix_confusion() {
        let open = Gate::new(vec![], vec!["bash:rm".into()]);
        assert!(open.check("bash:rmrf").is_ok());
        assert!(open.check("bash:rm").is_err());
        assert!(open.check("bash:rm -rf /").is_err());
        assert!(gate().check("bash:rmrf").is_ok());
    }

    #[test]
    fn absent_allow_rule_denies_with_empty_rule() {
        let err = gate().check("write:foo").unwrap_err();
        assert_eq!(err.rule, "");
    }

    #[test]
    fn default_permissions_gate() {
        let g = Gate::from_config(&Permissions::default());
        assert!(g.check("read:src/main.rs").is_ok());
        assert!(g.check("bash:git push origin").is_err());
        assert!(g.check("bash:rmdir /s /q tmp").is_err());
        assert!(g.check("bash:del file.txt").is_err());
        assert!(g.check("bash:erase file.txt").is_err());
        assert!(g.check("bash:Remove-Item foo").is_err());
        assert!(g.check("bash:remove-item foo").is_err());
        assert!(g.check("bash:unlink foo").is_err());
        assert!(g.check("bash:git reset --hard").is_err());
        assert!(g.check("bash:git clean -fdx").is_err());
    }

    #[test]
    fn layered_gate_narrows_specificity_and_enforces_monotonic_user_and_system_policy_deny() {
        // Empty layer slice fails closed.
        assert!(LayeredGate::from_layers(&[]).check("read:a.rs").is_err());

        let user = Permissions {
            allow: vec!["read".into(), "bash".into()],
            deny: vec!["bash:rm".into()],
        };
        // Project sets empty allow + empty deny: must NOT widen user.allow
        // (write stays denied) and must NOT clear user.deny (bash:rm stays denied).
        let project_empty = Permissions {
            allow: vec![],
            deny: vec!["bash:curl".into()],
        };
        let user_policy = Permissions {
            allow: vec![],
            deny: vec!["bash:wget".into(), "read:.env".into()],
        };
        let system_policy = Permissions {
            allow: vec![],
            deny: vec!["bash:nc".into()],
        };

        let layered = LayeredGate::from_layers(&[
            user.clone(),
            project_empty,
            user_policy.clone(),
            system_policy.clone(),
        ]);
        assert!(layered.check("read:src/lib.rs").is_ok());
        assert!(layered.check("bash:cargo test").is_ok());
        assert!(layered.check("write:src/lib.rs").is_err());
        assert!(layered.check("bash:rm -rf x").is_err());
        assert!(layered.check("bash:curl https://example.com").is_err());
        assert!(layered.check("bash:wget https://example.com").is_err());
        assert!(layered.check("read:.env").is_err());
        assert!(layered.check("bash:nc 127.0.0.1 8080").is_err());

        // Non-empty project allow narrows specificity conjunctively; empty
        // project deny cannot clear denies from user, user_policy, or system_policy.
        let project_narrow = Permissions {
            allow: vec!["bash:cargo test".into(), "read".into()],
            deny: vec![],
        };
        let narrowed =
            LayeredGate::from_layers(&[user, project_narrow, user_policy, system_policy]);
        assert!(narrowed.check("bash:cargo test").is_ok());
        assert!(narrowed.check("bash:cargo test --lib").is_ok());
        assert!(narrowed.check("bash:cargo test && ls").is_err());
        assert!(narrowed.check("bash:ls").is_err());
        assert!(narrowed.check("bash:rm -rf x").is_err());
        assert!(narrowed.check("bash:wget https://example.com").is_err());
        assert!(narrowed.check("bash:nc 127.0.0.1 8080").is_err());
        assert!(narrowed.check("read:.env").is_err());

        // Gate::into_gate preserves identical conjunctive behavior.
        let as_gate = narrowed.into_gate();
        assert!(as_gate.check("bash:cargo test").is_ok());
        assert!(as_gate.check("bash:ls").is_err());
        assert!(as_gate.check("bash:nc 127.0.0.1 8080").is_err());
    }

    #[test]
    fn bash_gate_blocks_whitespace_abs_path_chaining_git_flags_quotes_and_wrappers() {
        let g = Gate::from_config(&Permissions {
            allow: vec!["bash".into()],
            deny: Permissions::default().deny,
        });

        let blocked = [
            // Leading whitespace and tabs
            "   rm -rf tmp",
            "\trm file.txt",
            "  Remove-Item foo",
            "  remove-item foo",
            // Leading env assignments
            "FOO=1 BAR=\"a b\" rm -rf tmp",
            // Absolute paths and extensions
            "/bin/rm -rf tmp",
            "/usr/bin/git push origin main",
            r"C:\Windows\System32\cmd.exe /c del foo.txt",
            "rm.exe foo.txt",
            // Quotes and escapes
            "\"rm\" -rf tmp",
            "'rm' -rf tmp",
            "r\\m -rf tmp",
            // Chaining, pipes, newlines, backgrounding, subshells
            "echo ok && rm -rf tmp",
            "false || rm -rf tmp",
            "echo ok; rm -rf tmp",
            "echo ok | rm -rf tmp",
            "echo ok\nrm -rf tmp",
            "echo ok & rm -rf tmp",
            "(rm -rf tmp)",
            "echo $(rm -rf tmp)",
            "echo `rm -rf tmp`",
            "echo \"$(rm -rf tmp)\"",
            // Git global flags and alias execution
            "git -C /repo push origin main",
            "git --git-dir=.git --work-tree=. push",
            "git -c color.ui=never --no-pager -p reset --hard",
            "git --literal-pathspecs --bare clean -fdx",
            "git -c alias.boom='!rm -rf tmp' boom",
            // Shell and prefix wrappers
            "sh -c \"rm -rf tmp\"",
            "bash -lc 'git -C x push'",
            "zsh -c \"rm foo\"",
            "dash -c \"unlink foo\"",
            "cmd /c del foo.txt",
            "cmd /s /c \"erase foo.txt\"",
            "pwsh -NoProfile -Command \"Remove-Item foo\"",
            "powershell -c \"Remove-Item foo\"",
            "env FOO=1 rm foo",
            "env -i /bin/rm foo",
            "command rm foo",
            "exec rm foo",
            "nohup rm foo",
            "sudo -u root rm foo",
            "echo foo 2>&1&rm -rf tmp",
            "echo foo &>out.log & rm -rf tmp",
            "echo foo 2>&1 |& rm -rf tmp",
            "echo foo \\>& rm -rf tmp",
            "echo foo >|out.log; rm -rf tmp",
            // Interpreter wrappers
            "python -c \"import os; os.system('rm -rf tmp')\"",
            "python3 -c \"import subprocess; subprocess.run(['rm', '-rf', 'tmp'])\"",
            "node -e \"require('child_process').execSync('rm -rf tmp')\"",
            // Shell grouping, negation, control-flow keywords, leading redirections
            "{ rm -rf tmp; }",
            "! rm -rf tmp",
            "if true; then rm -rf tmp; fi",
            "while true; do rm -rf tmp; done",
            "if false; then echo ok; else rm -rf tmp; fi",
            "coproc rm -rf tmp",
            "</dev/null rm -rf tmp",
            "2>/dev/null rm -rf tmp",
            ">>out.log rm -rf tmp",
            "1>&2 rm -rf tmp",
            "&>out.log rm -rf tmp",
            ">|out.log rm -rf tmp",
            "< /dev/null rm -rf tmp",
            "> /dev/null rm -rf tmp",
            // Git -c execution sinks and non-bang aliases
            "git -c core.fsmonitor=\"rm -rf tmp\" status",
            "git -c core.sshCommand=\"rm -rf tmp\" fetch",
            "git -c core.pager=\"rm -rf tmp\" log",
            "git -c core.editor=\"rm -rf tmp\" commit",
            "git -c sequence.editor=\"rm -rf tmp\" rebase -i",
            "git -c diff.external=\"rm -rf tmp\" diff",
            "git -c credential.helper=\"!rm -rf tmp\" fetch",
            "git -c core.hooksPath=\"rm -rf tmp\" commit",
            "git -c filter.x.clean=\"rm -rf tmp\" status",
            "git -c filter.x.smudge=\"rm -rf tmp\" checkout",
            "git -c filter.x.process=\"rm -rf tmp\" status",
            "git -c diff.x.textconv=\"rm -rf tmp\" diff",
            "git -c merge.x.driver=\"rm -rf tmp\" merge",
            "git -c trailer.x.cmd=\"rm -rf tmp\" log",
            "git -c trailer.x.command=\"rm -rf tmp\" log",
            "git -c alias.p=push p origin main",
            "git -c alias.r=\"reset --hard\" r HEAD~1",
            // Wrapper flag clusters, fused args, colon syntax, xargs long options
            "sh -ce \"rm -rf tmp\"",
            "bash -cx \"rm -rf tmp\"",
            "env -S\"rm -rf tmp\"",
            "pwsh -c:\"Remove-Item foo\"",
            "powershell -Command:\"Remove-Item foo\"",
            "python -c\"import os; os.system('rm -rf tmp')\"",
            "node -e\"require('child_process').execSync('rm -rf tmp')\"",
            "node --eval \"require('child_process').execSync('rm -rf tmp')\"",
            "node --eval=\"require('child_process').execSync('rm -rf tmp')\"",
            "node -e 'require(\"child_process\").execFileSync(\"git\", [\"push\", \"origin\", \"main\"])'",
            "python -c \"import subprocess; subprocess.run(('git', 'push'))\"",
            "node -e 'require(\"child_process\").execSync(`rm -rf tmp`)'",
            "python -c \"import os; os.system ('rm -rf tmp')\"",
            "xargs --max-args 1 rm",
            "xargs --max-procs 4 rm",
            "xargs --replace rm {}",
            "xargs --replace={} rm {}",
            "xargs --delimiter , rm",
            "xargs --arg-file list.txt rm",
            "xargs --eof rm",
            "xargs --eof=STOP rm",
            "xargs -e rm",
            "xargs -l rm",
            // POSIX shell `-c` with `--`, separated flags, and `--rcfile`
            "sh -c -- \"rm -rf tmp\"",
            "bash -c -- \"rm -rf tmp\"",
            "sh -ce -- \"rm -rf tmp\"",
            "sh -c -e \"rm -rf tmp\"",
            "bash -c -l \"rm -rf tmp\"",
            "bash --rcfile /dev/null -c \"rm -rf tmp\"",
            "bash --init-file /dev/null -c -- \"rm -rf tmp\"",
            // Chained non-bang git aliases and additional git -c / sudo / env sinks
            "git -c alias.a=b -c alias.b=push a origin main",
            "git -c pager.log=\"rm -rf tmp\" log",
            "git -c core.askpass=\"rm -rf tmp\" fetch",
            "git -c difftool.x.cmd=\"rm -rf tmp\" difftool",
            "git -c mergetool.x.cmd=\"rm -rf tmp\" mergetool",
            "sudo --user root rm -rf tmp",
            "env --argv0 fake rm -rf tmp",
        ];

        for cmd in blocked {
            assert!(
                g.check(&format!("bash:{cmd}")).is_err(),
                "expected deny for bash:{cmd:?}"
            );
        }

        let allowed = [
            "echo hello",
            "cargo test --workspace",
            "cargo test 2>&1",
            "cargo test &>out.log",
            "cargo test >|out.log",
            "git status",
            "git -C sub diff --stat",
            "git -c core.fsmonitor=false status",
            "python -c \"print('hello rm')\"",
            "rmrf foo",
        ];
        for cmd in allowed {
            assert!(
                g.check(&format!("bash:{cmd}")).is_ok(),
                "unexpected deny for bash:{cmd:?}"
            );
        }

        // Narrow allowlists (e.g. `bash:cargo`) must still allow fd redirections
        // like `2>&1` while rejecting chained commands after them.
        let cargo_only = Gate::new(vec!["bash:cargo".into()], vec!["bash:rm".into()]);
        assert!(cargo_only.check("bash:cargo test 2>&1").is_ok());
        assert!(cargo_only.check("bash:cargo test &>out.log").is_ok());
        assert!(cargo_only.check("bash:cargo test >|out.log").is_ok());
        assert!(cargo_only.check("bash:cargo test 2>&1 && echo hi").is_err());
        assert!(cargo_only.check("bash:cargo test 2>&1 |& cat").is_err());
        assert!(cargo_only.check("bash:cargo test 2>&1&rm foo").is_err());
    }
}
