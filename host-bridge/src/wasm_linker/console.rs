//! Console I/O Host Functions
//!
//! Provides print, input, and console logging functions for WASM modules.
//! These require host access to stdout/stdin.
//!
//! All functions are generic over `WasmStateCore` to work with any runtime.

use super::helpers::{
    read_raw_bytes_or_trap, read_raw_string, read_string_from_caller, write_string_to_caller,
};
use super::state::WasmStateCore;
use crate::error::BridgeResult;
use tracing::info;
use wasmtime::{Caller, Linker};

/// Write `bytes` to stdout unchanged; a failed write traps.
fn write_stdout(bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    std::io::stdout()
        .lock()
        .write_all(bytes)
        .map_err(|e| anyhow::anyhow!("writing to stdout failed: {e}"))
}

/// Register all console/IO functions with the linker
pub fn register_functions<S: WasmStateCore>(linker: &mut Linker<S>) -> BridgeResult<()> {
    // =========================================
    // PRINT FUNCTIONS
    // =========================================

    // print / print_string (ptr, len): the bytes at ptr..ptr+len written to
    // stdout unchanged; printl adds a newline. A Clean string is a byte
    // sequence, so a string holding one byte of a multi-byte UTF-8 character
    // is written as that byte (no decoding, nothing dropped). A range outside
    // the module's memory traps.
    linker.func_wrap(
        "env",
        "print",
        |mut caller: Caller<'_, S>, ptr: i32, len: i32| -> anyhow::Result<()> {
            write_stdout(&read_raw_bytes_or_trap(&mut caller, ptr, len)?)
        },
    )?;

    linker.func_wrap(
        "env",
        "printl",
        |mut caller: Caller<'_, S>, ptr: i32, len: i32| -> anyhow::Result<()> {
            let mut bytes = read_raw_bytes_or_trap(&mut caller, ptr, len)?;
            bytes.push(b'\n');
            write_stdout(&bytes)
        },
    )?;

    linker.func_wrap(
        "env",
        "print_string",
        |mut caller: Caller<'_, S>, ptr: i32, len: i32| -> anyhow::Result<()> {
            write_stdout(&read_raw_bytes_or_trap(&mut caller, ptr, len)?)
        },
    )?;

    // print_integer - Print integer (i64 per spec)
    linker.func_wrap("env", "print_integer", |_: Caller<'_, S>, value: i64| {
        print!("{}", value);
    })?;

    // print_float - Print float
    linker.func_wrap("env", "print_float", |_: Caller<'_, S>, value: f64| {
        print!("{}", value);
    })?;

    // print_boolean - Print boolean
    linker.func_wrap("env", "print_boolean", |_: Caller<'_, S>, value: i32| {
        print!("{}", if value != 0 { "true" } else { "false" });
    })?;

    // =========================================
    // CONSOLE LOGGING FUNCTIONS
    // =========================================

    // console_log - Log message (raw string)
    linker.func_wrap(
        "env",
        "console_log",
        |mut caller: Caller<'_, S>, ptr: i32, len: i32| {
            if let Some(s) = read_raw_string(&mut caller, ptr, len) {
                info!("[LOG] {}", s);
                println!("{}", s);
            }
        },
    )?;

    // console_error - Log error (raw string)
    linker.func_wrap(
        "env",
        "console_error",
        |mut caller: Caller<'_, S>, ptr: i32, len: i32| {
            if let Some(s) = read_raw_string(&mut caller, ptr, len) {
                eprintln!("[ERROR] {}", s);
            }
        },
    )?;

    // error - LP-format (single ptr, 4-byte length prefix) per compiler 0.30.212+ signature
    linker.func_wrap(
        "env",
        "error",
        |mut caller: Caller<'_, S>, ptr: i32| -> i32 {
            if let Some(s) = read_string_from_caller(&mut caller, ptr) {
                eprintln!("[ERROR] {}", s);
            }
            0
        },
    )?;

    // console_warn - Log warning (raw string)
    linker.func_wrap(
        "env",
        "console_warn",
        |mut caller: Caller<'_, S>, ptr: i32, len: i32| {
            if let Some(s) = read_raw_string(&mut caller, ptr, len) {
                eprintln!("[WARN] {}", s);
            }
        },
    )?;

    // print_debug - Stderr with [DEBUG] prefix, gated on CLEAN_VERBOSE
    linker.func_wrap(
        "env",
        "print_debug",
        |mut caller: Caller<'_, S>, ptr: i32, len: i32| {
            if std::env::var("CLEAN_VERBOSE").is_ok() {
                if let Some(s) = read_raw_string(&mut caller, ptr, len) {
                    eprintln!("[DEBUG] {}", s);
                }
            }
        },
    )?;

    // print_error - Stderr with trailing newline
    linker.func_wrap(
        "env",
        "print_error",
        |mut caller: Caller<'_, S>, ptr: i32, len: i32| {
            if let Some(s) = read_raw_string(&mut caller, ptr, len) {
                eprintln!("{}", s);
            }
        },
    )?;

    // =========================================
    // INPUT FUNCTIONS
    // =========================================
    //
    // stdlib-reference.md §1 Input Behavior: the prompt is written to stdout
    // without a newline, then one line is read from stdin. Typed input
    // reprompts with a hint until the line parses; at end of input (stdin
    // closed) the call halts with a runtime error (a trap). A host whose
    // state says `stdin_input() == false` (an HTTP server has no console)
    // reads nothing and returns the type's zero value.
    //
    // The prompt of input / console_input / input_integer / input_float /
    // input_yesno is an LP pointer; input_range takes it as ptr + len.

    // input(prompt) -> LP string
    linker.func_wrap(
        "env",
        "input",
        |mut caller: Caller<'_, S>, prompt_ptr: i32| -> anyhow::Result<i32> {
            read_string_input(&mut caller, prompt_ptr)
        },
    )?;

    // console_input - Alias for input
    linker.func_wrap(
        "env",
        "console_input",
        |mut caller: Caller<'_, S>, prompt_ptr: i32| -> anyhow::Result<i32> {
            read_string_input(&mut caller, prompt_ptr)
        },
    )?;

    // input_integer(prompt) -> i64 (a Clean integer, decision 2.9)
    linker.func_wrap(
        "env",
        "input_integer",
        |mut caller: Caller<'_, S>, prompt_ptr: i32| -> anyhow::Result<i64> {
            if !caller.data().stdin_input() {
                return Ok(0);
            }
            let prompt = read_string_from_caller(&mut caller, prompt_ptr).unwrap_or_default();
            stdin_prompt(&prompt, INTEGER_HINT, parse_integer)
        },
    )?;

    // input_float(prompt) -> f64
    linker.func_wrap(
        "env",
        "input_float",
        |mut caller: Caller<'_, S>, prompt_ptr: i32| -> anyhow::Result<f64> {
            if !caller.data().stdin_input() {
                return Ok(0.0);
            }
            let prompt = read_string_from_caller(&mut caller, prompt_ptr).unwrap_or_default();
            stdin_prompt(&prompt, NUMBER_HINT, parse_number)
        },
    )?;

    // input_yesno(prompt) -> i32 (1 = yes, 0 = no)
    linker.func_wrap(
        "env",
        "input_yesno",
        |mut caller: Caller<'_, S>, prompt_ptr: i32| -> anyhow::Result<i32> {
            if !caller.data().stdin_input() {
                return Ok(0);
            }
            let prompt = read_string_from_caller(&mut caller, prompt_ptr).unwrap_or_default();
            stdin_prompt(&prompt, YES_NO_HINT, parse_yes_no)
        },
    )?;

    // input_range(prompt_ptr, prompt_len, min, max) -> i32
    linker.func_wrap(
        "env",
        "input_range",
        |mut caller: Caller<'_, S>,
         prompt_ptr: i32,
         prompt_len: i32,
         min: i32,
         max: i32|
         -> anyhow::Result<i32> {
            if !caller.data().stdin_input() {
                return Ok(min);
            }
            let prompt = read_raw_string(&mut caller, prompt_ptr, prompt_len).unwrap_or_default();
            let hint = format!("Please enter a whole number from {} to {}.", min, max);
            stdin_prompt(&prompt, &hint, |line| {
                // In range, so the value fits the i32 result exactly.
                parse_integer(line)
                    .filter(|n| (i64::from(min)..=i64::from(max)).contains(n))
                    .map(|n| n as i32)
            })
        },
    )?;

    Ok(())
}

const INTEGER_HINT: &str = "Please enter a whole number.";
const NUMBER_HINT: &str = "Please enter a number.";
const YES_NO_HINT: &str = "Please answer yes or no.";

/// `input` / `console_input`: one line of stdin without its line ending.
fn read_string_input<S: WasmStateCore>(
    caller: &mut Caller<'_, S>,
    prompt_ptr: i32,
) -> anyhow::Result<i32> {
    if !caller.data().stdin_input() {
        return Ok(write_string_to_caller(caller, ""));
    }
    let prompt = read_string_from_caller(caller, prompt_ptr).unwrap_or_default();
    let line = stdin_prompt(&prompt, "", |line| Some(line.to_string()))?;
    Ok(write_string_to_caller(caller, &line))
}

/// `prompt_line` on the process's stdin and stdout.
fn stdin_prompt<T>(
    prompt: &str,
    hint: &str,
    parse: impl Fn(&str) -> Option<T>,
) -> anyhow::Result<T> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    prompt_line(&mut stdin.lock(), &mut stdout.lock(), prompt, hint, parse)
}

/// Write `prompt` (no newline), read one line and hand it to `parse` without
/// its line ending. While `parse` rejects the line, write `hint` on its own
/// line and ask again. End of input is an error: the call halts.
fn prompt_line<T>(
    input: &mut impl std::io::BufRead,
    output: &mut impl std::io::Write,
    prompt: &str,
    hint: &str,
    parse: impl Fn(&str) -> Option<T>,
) -> anyhow::Result<T> {
    loop {
        output
            .write_all(prompt.as_bytes())
            .and_then(|()| output.flush())
            .map_err(|e| anyhow::anyhow!("writing the input prompt failed: {e}"))?;
        let mut line = String::new();
        let read = input
            .read_line(&mut line)
            .map_err(|e| anyhow::anyhow!("reading input failed: {e}"))?;
        if read == 0 {
            return Err(anyhow::anyhow!("input: end of input (stdin is closed)"));
        }
        if line.ends_with('\n') {
            line.pop();
            if line.ends_with('\r') {
                line.pop();
            }
        }
        if let Some(value) = parse(&line) {
            return Ok(value);
        }
        output
            .write_all(format!("{hint}\n").as_bytes())
            .map_err(|e| anyhow::anyhow!("writing the input hint failed: {e}"))?;
    }
}

/// A whole number that fits the `input_integer` result; partial matches such
/// as `12abc` are rejected.
fn parse_integer(line: &str) -> Option<i64> {
    line.trim().parse::<i64>().ok()
}

/// A finite number; partial matches, `inf` and `NaN` are rejected.
fn parse_number(line: &str) -> Option<f64> {
    line.trim().parse::<f64>().ok().filter(|n| n.is_finite())
}

/// yes/no, y/n, true/false or 1/0, in any letter case.
fn parse_yes_no(line: &str) -> Option<i32> {
    match line.trim().to_ascii_lowercase().as_str() {
        "yes" | "y" | "true" | "1" => Some(1),
        "no" | "n" | "false" | "0" => Some(0),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn run<T>(
        stdin: &str,
        prompt: &str,
        hint: &str,
        parse: impl Fn(&str) -> Option<T>,
    ) -> (anyhow::Result<T>, String) {
        let mut out = Vec::new();
        let result = prompt_line(&mut Cursor::new(stdin), &mut out, prompt, hint, parse);
        (result, String::from_utf8(out).unwrap())
    }

    #[test]
    fn string_input_prints_the_prompt_and_reads_one_line() {
        let mut input = Cursor::new("Ada\r\nBob\n");
        let mut out = Vec::new();
        let first = prompt_line(&mut input, &mut out, "Name? ", "", |l| Some(l.to_string()));
        let second = prompt_line(&mut input, &mut out, "Again? ", "", |l| Some(l.to_string()));
        assert_eq!(first.unwrap(), "Ada");
        assert_eq!(second.unwrap(), "Bob");
        assert_eq!(String::from_utf8(out).unwrap(), "Name? Again? ");
    }

    #[test]
    fn last_line_without_newline_is_read() {
        let (value, _) = run(" x ", "", "", |l| Some(l.to_string()));
        assert_eq!(value.unwrap(), " x ");
    }

    #[test]
    fn end_of_input_halts() {
        let (value, out) = run("", "Name? ", "", |l| Some(l.to_string()));
        assert!(value.unwrap_err().to_string().contains("end of input"));
        assert_eq!(out, "Name? ");
    }

    #[test]
    fn integer_input_reprompts_until_valid() {
        let (value, out) = run("12abc\n\n 42 \n", "Age? ", INTEGER_HINT, parse_integer);
        assert_eq!(value.unwrap(), 42);
        assert_eq!(out, format!("Age? {h}\nAge? {h}\nAge? ", h = INTEGER_HINT));
    }

    #[test]
    fn integer_input_is_64_bit() {
        // decision 2.9: a Clean integer is i64, so input past 2^31 is exact.
        assert_eq!(parse_integer("8589934599"), Some(8_589_934_599));
        assert_eq!(parse_integer("-9223372036854775808"), Some(i64::MIN));
        assert_eq!(parse_integer("9223372036854775808"), None);
    }

    #[test]
    fn integer_input_halts_at_end_of_input_after_bad_lines() {
        let (value, _) = run("abc\n", "Age? ", INTEGER_HINT, parse_integer);
        assert!(value.is_err());
    }

    #[test]
    fn number_input_rejects_partial_and_non_finite_text() {
        assert_eq!(parse_number("3.5"), Some(3.5));
        assert_eq!(parse_number(" -2 "), Some(-2.0));
        assert_eq!(parse_number("3.5x"), None);
        assert_eq!(parse_number("inf"), None);
        assert_eq!(parse_number("NaN"), None);
    }

    #[test]
    fn yes_no_input_accepts_the_spec_words() {
        for yes in ["yes", "Y", "TRUE", "1"] {
            assert_eq!(parse_yes_no(yes), Some(1), "{yes}");
        }
        for no in ["No", "n", "false", "0"] {
            assert_eq!(parse_yes_no(no), Some(0), "{no}");
        }
        assert_eq!(parse_yes_no("maybe"), None);
    }
}
