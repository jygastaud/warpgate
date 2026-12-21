//! Read-only RESP command tap for audit logging.
//!
//! After authentication the session relays raw bytes, so commands are not
//! decoded on the forwarding path anymore. [`CommandLogger`] is fed a copy of
//! every client->target chunk and reassembles the commands in it (RESP
//! multibulk arrays and inline commands, split across reads or pipelined many
//! per read) only to emit one `Command` log line per command, the way the
//! PostgreSQL protocol logs `Query`. It never touches the bytes that are
//! forwarded. Arguments are truncated, and secrets in commands that carry
//! credentials are replaced by `***`.
//!
//! The listener's `redis.command_log` setting ([`CommandLogMode`]) picks how
//! much is logged:
//! - `full` (default): every command gets its own line, like PostgreSQL. Every
//!   log line is also a row in the database log table, so bulk traffic
//!   (`--pipe` imports, benchmarks) costs throughput and database space.
//! - `sampled`: each session logs commands individually up to a budget (a
//!   burst of [`LOG_BURST`], then [`LOG_RATE_PER_SEC`] per second); commands
//!   over the budget are only accounted for, by name and count, in a
//!   `Commands not logged individually` line at most once per
//!   [`SUMMARY_INTERVAL`] and when the session ends.
//! - `off`: the stream is not parsed and no command is logged.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use tracing::{info, warn};
use warpgate_common::CommandLogMode;

/// Bytes of each argument kept for the log line.
const MAX_ARG_LOG_BYTES: usize = 256;
/// Approximate maximum length of one log line.
const MAX_LINE_BYTES: usize = 4096;
/// Longest inline command Redis itself accepts (`PROTO_INLINE_MAX_SIZE`).
const MAX_INLINE_BYTES: usize = 64 * 1024;
/// A `*<n>` / `$<n>` header line is never longer than this.
const MAX_HEADER_BYTES: usize = 32;
/// Redis' own limits on a multibulk request.
const MAX_ARGS: i64 = 1024 * 1024 * 1024;
const MAX_BULK_LEN: i64 = 512 * 1024 * 1024;
/// Arguments kept per command; later ones are only counted (they would not
/// fit in the log line anyway).
const MAX_KEPT_ARGS: usize = 256;

pub const MASK: &str = "***";

/// Commands a session may log individually in a burst...
const LOG_BURST: f64 = 20.0;
/// ...and per second after that.
const LOG_RATE_PER_SEC: f64 = 5.0;
/// How often commands over the budget are summarized.
const SUMMARY_INTERVAL: Duration = Duration::from_secs(1);
/// Distinct command names listed in a summary; the rest are counted as `…`.
const MAX_SUMMARY_NAMES: usize = 32;

/// What [`CommandLogger`] asks to be logged.
#[derive(Debug, PartialEq, Eq)]
enum LogLine<'a> {
    /// One command, formatted and masked.
    Command(&'a str),
    /// Commands over the logging budget: total and `NAME×count, ...`.
    Suppressed { count: u64, commands: &'a str },
}

fn log_line(line: LogLine<'_>) {
    match line {
        LogLine::Command(command) => info!(command = %command, "Command"),
        LogLine::Suppressed { count, commands } => info!(
            count,
            commands = %commands,
            "Commands not logged individually (logging rate limit)"
        ),
    }
}

#[derive(Debug)]
struct Budget {
    tokens: f64,
    last_refill: Option<Instant>,
    suppressed: Vec<(String, u64)>,
    suppressed_other: u64,
    suppressed_total: u64,
    suppressed_since: Option<Instant>,
}

impl Budget {
    fn new() -> Self {
        Self {
            tokens: LOG_BURST,
            last_refill: None,
            suppressed: Vec::new(),
            suppressed_other: 0,
            suppressed_total: 0,
            suppressed_since: None,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        if let Some(last) = self.last_refill {
            let elapsed = now.saturating_duration_since(last).as_secs_f64();
            self.tokens = (self.tokens + elapsed * LOG_RATE_PER_SEC).min(LOG_BURST);
        }
        self.last_refill = Some(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn suppress(&mut self, name: String, now: Instant) {
        self.suppressed_total += 1;
        self.suppressed_since.get_or_insert(now);
        if let Some(entry) = self.suppressed.iter_mut().find(|(n, _)| *n == name) {
            entry.1 += 1;
        } else if self.suppressed.len() < MAX_SUMMARY_NAMES {
            self.suppressed.push((name, 1));
        } else {
            self.suppressed_other += 1;
        }
    }

    /// Emits the pending summary if it is due (or `force`d).
    fn flush(&mut self, now: Instant, force: bool, emit: &mut dyn FnMut(LogLine<'_>)) {
        let Some(since) = self.suppressed_since else {
            return;
        };
        if !force && now.saturating_duration_since(since) < SUMMARY_INTERVAL {
            return;
        }
        let mut commands = String::new();
        for (i, (name, count)) in self.suppressed.iter().enumerate() {
            if i > 0 {
                commands.push_str(", ");
            }
            let _ = write!(commands, "{name}×{count}");
        }
        if self.suppressed_other > 0 {
            let _ = write!(commands, ", …×{}", self.suppressed_other);
        }
        emit(LogLine::Suppressed {
            count: self.suppressed_total,
            commands: &commands,
        });
        self.suppressed.clear();
        self.suppressed_other = 0;
        self.suppressed_total = 0;
        self.suppressed_since = None;
    }
}

#[derive(Debug)]
struct Arg {
    /// First [`MAX_ARG_LOG_BYTES`] bytes of the argument.
    prefix: Vec<u8>,
    /// Full length of the argument.
    len: usize,
}

#[derive(Debug)]
enum State {
    /// At the start of a command: reading the first line.
    Line,
    /// Inside `*<n>`: reading the `$<len>` header of the next argument.
    BulkHeader { remaining_args: usize },
    /// Reading the body of an argument.
    BulkBody {
        remaining_args: usize,
        remaining_bytes: usize,
    },
    /// Expecting the CRLF after an argument body.
    BulkTrailer { remaining_args: usize, seen: usize },
    /// The stream could not be parsed; nothing more is logged.
    Disabled,
}

#[derive(Debug)]
pub struct CommandLogger {
    mode: CommandLogMode,
    state: State,
    line: Vec<u8>,
    args: Vec<Arg>,
    /// Arguments of the current command past [`MAX_KEPT_ARGS`].
    dropped_args: usize,
    budget: Budget,
}

impl CommandLogger {
    pub fn new(mode: CommandLogMode) -> Self {
        Self {
            mode,
            state: if mode == CommandLogMode::Off {
                State::Disabled
            } else {
                State::Line
            },
            line: Vec::new(),
            args: Vec::new(),
            dropped_args: 0,
            budget: Budget::new(),
        }
    }

    /// Feeds a chunk of client->target bytes. Logs the commands completed by
    /// this chunk (all of them, or within the logging budget in `sampled`
    /// mode, see the module docs).
    pub fn feed(&mut self, data: &[u8]) {
        if self.mode == CommandLogMode::Off {
            return;
        }
        self.feed_with(data, Instant::now(), &mut log_line);
    }

    /// Logs the summary of commands still over the budget; call when the
    /// session ends.
    pub fn finish(&mut self) {
        self.budget.flush(Instant::now(), true, &mut log_line);
    }

    fn feed_with(&mut self, mut data: &[u8], now: Instant, emit: &mut dyn FnMut(LogLine<'_>)) {
        while !data.is_empty() {
            match self.step(data, now, emit) {
                Ok(consumed) => data = data.get(consumed..).unwrap_or_default(),
                Err(reason) => {
                    warn!(
                        reason,
                        "Could not parse the Redis command stream, command logging is disabled for the rest of this session"
                    );
                    self.state = State::Disabled;
                    self.line = Vec::new();
                    self.args = Vec::new();
                    return;
                }
            }
        }
    }

    /// Consumes a prefix of `data`, returns how many bytes it used.
    fn step(
        &mut self,
        data: &[u8],
        now: Instant,
        emit: &mut dyn FnMut(LogLine<'_>),
    ) -> Result<usize, &'static str> {
        match self.state {
            State::Disabled => Ok(data.len()),
            State::Line => {
                let Some(consumed) = self.read_line(data, MAX_INLINE_BYTES)? else {
                    return Ok(data.len());
                };
                let line = std::mem::take(&mut self.line);
                if line.first() == Some(&b'*') {
                    let count = parse_int(line.get(1..).unwrap_or_default())
                        .ok_or("invalid multibulk length")?;
                    if count > MAX_ARGS {
                        return Err("invalid multibulk length");
                    }
                    if count > 0 {
                        self.state = State::BulkHeader {
                            remaining_args: count as usize,
                        };
                    }
                } else {
                    let args = split_inline(&line);
                    if !args.is_empty() {
                        self.args = args;
                        self.emit_command(now, emit);
                    }
                }
                Ok(consumed)
            }
            State::BulkHeader { remaining_args } => {
                let Some(consumed) = self.read_line(data, MAX_HEADER_BYTES)? else {
                    return Ok(data.len());
                };
                let line = std::mem::take(&mut self.line);
                if line.first() != Some(&b'$') {
                    return Err("expected '$' in a multibulk command");
                }
                let len =
                    parse_int(line.get(1..).unwrap_or_default()).ok_or("invalid bulk length")?;
                if !(0..=MAX_BULK_LEN).contains(&len) {
                    return Err("invalid bulk length");
                }
                if self.args.len() < MAX_KEPT_ARGS {
                    self.args.push(Arg {
                        prefix: Vec::new(),
                        len: len as usize,
                    });
                } else {
                    self.dropped_args += 1;
                }
                self.state = if len == 0 {
                    State::BulkTrailer {
                        remaining_args,
                        seen: 0,
                    }
                } else {
                    State::BulkBody {
                        remaining_args,
                        remaining_bytes: len as usize,
                    }
                };
                Ok(consumed)
            }
            State::BulkBody {
                remaining_args,
                remaining_bytes,
            } => {
                let take = remaining_bytes.min(data.len());
                if self.dropped_args == 0
                    && let Some(arg) = self.args.last_mut()
                {
                    let room = MAX_ARG_LOG_BYTES.saturating_sub(arg.prefix.len());
                    if let Some(bytes) = data.get(..take.min(room)) {
                        arg.prefix.extend_from_slice(bytes);
                    }
                }
                let left = remaining_bytes - take;
                self.state = if left == 0 {
                    State::BulkTrailer {
                        remaining_args,
                        seen: 0,
                    }
                } else {
                    State::BulkBody {
                        remaining_args,
                        remaining_bytes: left,
                    }
                };
                Ok(take)
            }
            State::BulkTrailer {
                remaining_args,
                seen,
            } => {
                let expected = if seen == 0 { b'\r' } else { b'\n' };
                if data.first() != Some(&expected) {
                    return Err("missing CRLF after a bulk argument");
                }
                if seen == 0 {
                    self.state = State::BulkTrailer {
                        remaining_args,
                        seen: 1,
                    };
                } else if remaining_args > 1 {
                    self.state = State::BulkHeader {
                        remaining_args: remaining_args - 1,
                    };
                } else {
                    self.state = State::Line;
                    self.emit_command(now, emit);
                }
                Ok(1)
            }
        }
    }

    /// Accumulates a `\n`-terminated line into `self.line` (without the
    /// line ending). `Ok(None)` means the chunk ended before the line did.
    fn read_line(&mut self, data: &[u8], limit: usize) -> Result<Option<usize>, &'static str> {
        match data.iter().position(|b| *b == b'\n') {
            Some(pos) => {
                let part = data.get(..pos).unwrap_or_default();
                if self.line.len() + part.len() > limit + 1 {
                    return Err("command line too long");
                }
                self.line.extend_from_slice(part);
                if self.line.last() == Some(&b'\r') {
                    self.line.pop();
                }
                Ok(Some(pos + 1))
            }
            None => {
                if self.line.len() + data.len() > limit + 1 {
                    return Err("command line too long");
                }
                self.line.extend_from_slice(data);
                Ok(None)
            }
        }
    }

    fn emit_command(&mut self, now: Instant, emit: &mut dyn FnMut(LogLine<'_>)) {
        let args = std::mem::take(&mut self.args);
        let dropped = std::mem::take(&mut self.dropped_args);
        if self.mode != CommandLogMode::Sampled {
            emit(LogLine::Command(&format_command(&args, dropped)));
            return;
        }
        self.budget.flush(now, false, emit);
        if self.budget.take(now) {
            emit(LogLine::Command(&format_command(&args, dropped)));
        } else {
            self.budget.suppress(command_name(&args), now);
        }
    }
}

/// The uppercased command name, as shown in summaries.
fn command_name(args: &[Arg]) -> String {
    let mut name = String::new();
    if let Some(first) = args.first() {
        let upper = first.prefix.to_ascii_uppercase();
        push_escaped(
            &mut name,
            upper.get(..upper.len().min(32)).unwrap_or_default(),
        );
    }
    name
}

fn parse_int(bytes: &[u8]) -> Option<i64> {
    std::str::from_utf8(bytes).ok()?.trim().parse().ok()
}

/// Splits an inline command the way `sdssplitargs` does for the common cases:
/// whitespace separated, with `"..."` (backslash escapes) and `'...'` quoting.
fn split_inline(line: &[u8]) -> Vec<Arg> {
    let mut args = Vec::new();
    let mut i = 0;
    while i < line.len() {
        while line.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
            i += 1;
        }
        if i >= line.len() {
            break;
        }
        let mut current = Vec::new();
        match line.get(i) {
            Some(b'"') => {
                i += 1;
                while let Some(&b) = line.get(i) {
                    i += 1;
                    match b {
                        b'"' => break,
                        b'\\' => {
                            if let Some(&next) = line.get(i) {
                                i += 1;
                                current.push(match next {
                                    b'n' => b'\n',
                                    b'r' => b'\r',
                                    b't' => b'\t',
                                    other => other,
                                });
                            }
                        }
                        other => current.push(other),
                    }
                }
            }
            Some(b'\'') => {
                i += 1;
                while let Some(&b) = line.get(i) {
                    i += 1;
                    if b == b'\'' {
                        break;
                    }
                    current.push(b);
                }
            }
            _ => {
                while let Some(&b) = line.get(i) {
                    if b.is_ascii_whitespace() {
                        break;
                    }
                    current.push(b);
                    i += 1;
                }
            }
        }
        let len = current.len();
        current.truncate(MAX_ARG_LOG_BYTES);
        args.push(Arg {
            prefix: current,
            len,
        });
    }
    args
}

fn eq(arg: Option<&Arg>, word: &[u8]) -> bool {
    arg.is_some_and(|a| a.len == word.len() && a.prefix.eq_ignore_ascii_case(word))
}

/// Indices of the arguments of `args` that carry credentials.
fn secret_positions(args: &[Arg]) -> Vec<bool> {
    let mut secret = vec![false; args.len()];
    let mut mark = |i: usize| {
        if let Some(s) = secret.get_mut(i) {
            *s = true;
        }
    };
    let name = args.first();
    if eq(name, b"AUTH") {
        // AUTH <password> / AUTH <username> <password>: hide everything
        (1..args.len()).for_each(&mut mark);
    } else if eq(name, b"HELLO") {
        // HELLO <proto> [AUTH <username> <password>] [SETNAME <name>]
        let mut i = 2;
        while i < args.len() {
            if eq(args.get(i), b"AUTH") {
                mark(i + 1);
                mark(i + 2);
                i += 3;
            } else {
                i += 1;
            }
        }
    } else if eq(name, b"ACL") && eq(args.get(1), b"SETUSER") {
        // >pass / <pass add/remove a password, #hash / !hash a hashed one
        for (i, arg) in args.iter().enumerate().skip(3) {
            if matches!(arg.prefix.first(), Some(b'>' | b'<' | b'#' | b'!')) {
                mark(i);
            }
        }
    } else if eq(name, b"CONFIG") && eq(args.get(1), b"SET") {
        // CONFIG SET <param> <value> [<param> <value> ...]
        let mut i = 2;
        while i + 1 < args.len() {
            if is_secret_config(args.get(i)) {
                mark(i + 1);
            }
            i += 2;
        }
    } else if eq(name, b"MIGRATE") {
        // ... [AUTH <password> | AUTH2 <username> <password>] [KEYS ...]
        let mut i = 6;
        while i < args.len() {
            if eq(args.get(i), b"AUTH") {
                mark(i + 1);
                i += 2;
            } else if eq(args.get(i), b"AUTH2") {
                mark(i + 1);
                mark(i + 2);
                i += 3;
            } else if eq(args.get(i), b"KEYS") {
                break;
            } else {
                i += 1;
            }
        }
    } else if eq(name, b"SENTINEL") && eq(args.get(1), b"SET") {
        // SENTINEL SET <master> <option> <value> ...
        let mut i = 3;
        while i + 1 < args.len() {
            if is_secret_config(args.get(i)) {
                mark(i + 1);
            }
            i += 2;
        }
    } else if eq(name, b"SENTINEL") && eq(args.get(1), b"CONFIG") && eq(args.get(2), b"SET") {
        let mut i = 3;
        while i + 1 < args.len() {
            if is_secret_config(args.get(i)) {
                mark(i + 1);
            }
            i += 2;
        }
    }
    secret
}

fn is_secret_config(param: Option<&Arg>) -> bool {
    const SECRET_PARAMS: &[&[u8]] = &[
        b"requirepass",
        b"masterauth",
        b"masteruser",
        b"tls-key-file-pass",
        b"tls-client-key-file-pass",
        b"auth-pass",
        b"sentinel-pass",
    ];
    SECRET_PARAMS.iter().any(|p| eq(param, p))
}

fn format_command(args: &[Arg], dropped_args: usize) -> String {
    let secret = secret_positions(args);
    let mut out = String::new();
    for (i, arg) in args.iter().enumerate() {
        if i > 0 && out.len() + arg.prefix.len() + 24 > MAX_LINE_BYTES {
            let _ = write!(out, " …(+{} more args)", args.len() - i + dropped_args);
            return finish_line(out);
        }
        if i > 0 {
            out.push(' ');
        }
        if secret.get(i).copied().unwrap_or(false) {
            out.push_str(MASK);
            continue;
        }
        if i == 0 {
            push_escaped(&mut out, &arg.prefix.to_ascii_uppercase());
        } else {
            push_escaped(&mut out, &arg.prefix);
        }
        if arg.len > arg.prefix.len() {
            let _ = write!(out, "…({} bytes)", arg.len);
        }
    }
    if dropped_args > 0 {
        let _ = write!(out, " …(+{dropped_args} more args)");
    }
    finish_line(out)
}

fn finish_line(mut out: String) -> String {
    if out.len() > MAX_LINE_BYTES + 64 {
        let mut cut = MAX_LINE_BYTES;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out.push('…');
    }
    out
}

/// Plain printable arguments are written as-is; anything with whitespace,
/// quotes or non-printable bytes is double-quoted with `\xNN` escapes, like
/// `redis-cli` and `MONITOR` print them.
fn push_escaped(out: &mut String, bytes: &[u8]) {
    let plain = !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_graphic() && *b != b'"' && *b != b'\'' && *b != b'\\');
    if plain {
        out.extend(bytes.iter().map(|b| *b as char));
        return;
    }
    out.push('"');
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b' ' => out.push(' '),
            b if b.is_ascii_graphic() => out.push(b as char),
            b => {
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(chunks: &[&[u8]]) -> (Vec<String>, bool) {
        run_mode(CommandLogMode::Full, chunks)
    }

    fn run_mode(mode: CommandLogMode, chunks: &[&[u8]]) -> (Vec<String>, bool) {
        let mut logger = CommandLogger::new(mode);
        let mut lines = Vec::new();
        let now = Instant::now();
        for chunk in chunks {
            logger.feed_with(chunk, now, &mut |l| match l {
                LogLine::Command(c) => lines.push(c.to_string()),
                LogLine::Suppressed { count, commands } => {
                    lines.push(format!("suppressed {count}: {commands}"))
                }
            });
        }
        let disabled = matches!(logger.state, State::Disabled);
        (lines, disabled)
    }

    fn resp(args: &[&[u8]]) -> Vec<u8> {
        let mut out = format!("*{}\r\n", args.len()).into_bytes();
        for a in args {
            out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
            out.extend_from_slice(a);
            out.extend_from_slice(b"\r\n");
        }
        out
    }

    #[test]
    fn logs_a_simple_command() {
        let (lines, _) = run(&[&resp(&[b"set", b"lab:k1", b"xin chao"])]);
        assert_eq!(lines, vec![r#"SET lab:k1 "xin chao""#]);
    }

    #[test]
    fn reassembles_a_command_split_at_every_byte() {
        let data = resp(&[b"GET", b"some-key"]);
        let chunks: Vec<&[u8]> = data.chunks(1).collect();
        let (lines, disabled) = run(&chunks);
        assert!(!disabled);
        assert_eq!(lines, vec!["GET some-key"]);
    }

    #[test]
    fn logs_every_command_of_a_pipeline() {
        let mut data = Vec::new();
        data.extend(resp(&[b"MULTI"]));
        data.extend(resp(&[b"INCR", b"c"]));
        data.extend(resp(&[b"EXEC"]));
        data.extend(b"PING\r\n");
        let (lines, _) = run(&[&data]);
        assert_eq!(lines, vec!["MULTI", "INCR c", "EXEC", "PING"]);
    }

    #[test]
    fn parses_inline_commands() {
        let (lines, _) = run(&[b"set k \"a b\" 'c d'\r\n\r\nping\n"]);
        assert_eq!(lines, vec![r#"SET k "a b" "c d""#, "PING"]);
    }

    #[test]
    fn truncates_long_and_escapes_binary_arguments() {
        let big = vec![b'x'; 10_000];
        let (lines, _) = run(&[&resp(&[b"SET", b"\x00\xffk", &big])]);
        let line = lines.first().unwrap();
        assert!(line.starts_with(r#"SET "\x00\xffk" xxxx"#), "{line}");
        assert!(line.ends_with("…(10000 bytes)"), "{line}");
        assert!(line.len() < MAX_ARG_LOG_BYTES + 64);
    }

    #[test]
    fn caps_the_line_length() {
        let arg = vec![b'v'; 300];
        let mut args: Vec<&[u8]> = vec![b"RPUSH", b"list"];
        for _ in 0..100 {
            args.push(&arg);
        }
        let (lines, _) = run(&[&resp(&args)]);
        let line = lines.first().unwrap();
        assert!(line.len() <= MAX_LINE_BYTES + 128, "{}", line.len());
        assert!(line.contains("more args)"), "{line}");

        // many tiny arguments: only MAX_KEPT_ARGS are kept, the rest counted
        let mut args: Vec<&[u8]> = vec![b"DEL"];
        args.extend(std::iter::repeat_n(b"k".as_slice(), 1000));
        let (lines, _) = run(&[&resp(&args), &resp(&[b"PING"])]);
        assert!(
            lines.first().unwrap().ends_with("…(+745 more args)"),
            "{lines:?}"
        );
        assert_eq!(lines.get(1).map(String::as_str), Some("PING"));
    }

    #[test]
    fn masks_credentials() {
        let cases: &[(&[&[u8]], &str)] = &[
            (&[b"AUTH", b"canary"], "AUTH ***"),
            (&[b"auth", b"user", b"canary"], "AUTH *** ***"),
            (
                &[
                    b"HELLO", b"3", b"AUTH", b"user", b"canary", b"SETNAME", b"x",
                ],
                "HELLO 3 AUTH *** *** SETNAME x",
            ),
            (
                &[
                    b"ACL", b"SETUSER", b"u1", b"on", b">canary", b"<old", b"#abc", b"~*", b"+@all",
                ],
                "ACL SETUSER u1 on *** *** *** ~* +@all",
            ),
            (
                &[
                    b"CONFIG",
                    b"SET",
                    b"requirepass",
                    b"canary",
                    b"maxmemory",
                    b"1mb",
                ],
                "CONFIG SET requirepass *** maxmemory 1mb",
            ),
            (
                &[b"config", b"set", b"masterauth", b"canary"],
                "CONFIG set masterauth ***",
            ),
            (
                &[
                    b"MIGRATE", b"h", b"6379", b"", b"0", b"5000", b"AUTH2", b"u", b"canary",
                    b"KEYS", b"a",
                ],
                r#"MIGRATE h 6379 "" 0 5000 AUTH2 *** *** KEYS a"#,
            ),
            (
                &[
                    b"MIGRATE", b"h", b"6379", b"k", b"0", b"5000", b"AUTH", b"canary",
                ],
                "MIGRATE h 6379 k 0 5000 AUTH ***",
            ),
        ];
        for (args, expected) in cases {
            let (lines, _) = run(&[&resp(args)]);
            assert_eq!(lines.first().map(String::as_str), Some(*expected));
            assert!(!lines.iter().any(|l| l.contains("canary")));
        }
        let (lines, _) = run(&[b"AUTH canary\r\n"]);
        assert_eq!(lines, vec!["AUTH ***"]);
    }

    #[test]
    fn gives_up_on_corrupt_input_without_panicking() {
        let (lines, disabled) = run(&[
            b"*2\r\n$3\r\nGET\r\nnot-a-bulk\r\n",
            b"*1\r\n$4\r\nPING\r\n",
        ]);
        assert!(disabled);
        assert!(lines.is_empty());
        let (_, disabled) = run(&[b"*abc\r\n"]);
        assert!(disabled);
        let (_, disabled) = run(&[b"*1\r\n$3\r\nGETxx"]);
        assert!(disabled);
    }

    /// 100+ junk commands, then the commands an auditor cares about.
    fn junk_then_real_commands() -> Vec<u8> {
        let mut pipeline = Vec::new();
        for i in 0..10_000 {
            pipeline.extend(resp(&[b"SET", format!("junk{i}").as_bytes(), b"v"]));
        }
        pipeline.extend(resp(&[b"DEL", b"customer:42"]));
        pipeline.extend(resp(&[b"CONFIG", b"SET", b"maxmemory", b"1mb"]));
        pipeline.extend(resp(&[b"KEYS", b"customer:*"]));
        pipeline
    }

    #[test]
    fn full_mode_logs_every_command_with_its_arguments() {
        let (lines, disabled) = run_mode(CommandLogMode::Full, &[&junk_then_real_commands()]);
        assert!(!disabled);
        assert_eq!(lines.len(), 10_003);
        assert_eq!(lines.first().map(String::as_str), Some("SET junk0 v"));
        assert_eq!(
            lines.get(10_000..),
            Some(
                &[
                    "DEL customer:42".to_string(),
                    "CONFIG SET maxmemory 1mb".to_string(),
                    "KEYS customer:*".to_string(),
                ][..]
            )
        );
        assert!(!lines.iter().any(|l| l.starts_with("suppressed")));
    }

    #[test]
    fn off_mode_logs_nothing() {
        let (lines, disabled) = run_mode(CommandLogMode::Off, &[&junk_then_real_commands()]);
        assert!(lines.is_empty());
        assert!(disabled);
        let mut logger = CommandLogger::new(CommandLogMode::Off);
        logger.feed(b"*abc\r\n"); // not even parsed, so no warning either
        assert!(matches!(logger.state, State::Disabled));
    }

    #[test]
    fn sampled_mode_rate_limits_individual_lines_but_accounts_for_every_command() {
        let lines = std::cell::RefCell::new(Vec::<String>::new());
        let mut emit = |l: LogLine<'_>| match l {
            LogLine::Command(c) => lines.borrow_mut().push(c.to_string()),
            LogLine::Suppressed { count, commands } => lines
                .borrow_mut()
                .push(format!("suppressed {count}: {commands}")),
        };
        let mut logger = CommandLogger::new(CommandLogMode::Sampled);
        let start = Instant::now();
        let mut pipeline = Vec::new();
        for i in 0..10_000 {
            pipeline.extend(resp(&[b"SET", format!("k{i}").as_bytes(), b"v"]));
        }
        pipeline.extend(resp(&[b"DEL", b"k1"]));
        logger.feed_with(&pipeline, start, &mut emit);
        // the burst is logged one by one, the rest waits for the summary
        assert_eq!(lines.borrow().len(), LOG_BURST as usize);
        // a second later: the summary comes first, then the new command
        let later = start + Duration::from_secs(1);
        logger.feed_with(&resp(&[b"GET", b"k1"]), later, &mut emit);
        assert_eq!(
            lines.borrow().get(LOG_BURST as usize).map(String::as_str),
            Some("suppressed 9981: SET×9980, DEL×1")
        );
        assert_eq!(lines.borrow().last().map(String::as_str), Some("GET k1"));
        // the session end flushes whatever is left
        logger.feed_with(&pipeline, later, &mut emit);
        logger.budget.flush(later, true, &mut emit);
        assert!(lines.borrow().last().unwrap().starts_with("suppressed "));
    }

    #[test]
    fn empty_arrays_are_skipped() {
        let (lines, disabled) = run(&[b"*0\r\n*1\r\n$4\r\nPING\r\n"]);
        assert!(!disabled);
        assert_eq!(lines, vec!["PING"]);
    }
}
