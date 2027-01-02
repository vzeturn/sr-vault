//! The only place that starts other programs: fixed program names, argument lists, empty environment, no shell.
use std::io::{Read, Write};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, thiserror::Error)]
#[error("{program}: {message}")]
pub struct CmdError {
    pub program: &'static str,
    pub code: Option<i32>,
    pub message: String,
}

pub trait Runner {
    /// Standard output on success. `input` goes to standard input.
    fn run(
        &self,
        program: &'static str,
        args: &[&str],
        input: Option<&[u8]>,
    ) -> Result<String, CmdError>;
}

#[derive(Debug, Clone, Copy)]
pub struct System;

impl Runner for System {
    fn run(
        &self,
        program: &'static str,
        args: &[&str],
        input: Option<&[u8]>,
    ) -> Result<String, CmdError> {
        let fail = |code, message: String| CmdError {
            program,
            code,
            message,
        };
        let mut child = Command::new(program)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin:/usr/lib/systemd")
            .env("LC_ALL", "C.UTF-8")
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| fail(None, e.to_string()))?;
        // In a thread: a rule set can be larger than the pipe.
        let writer = input
            .map(<[u8]>::to_vec)
            .zip(child.stdin.take())
            .map(|(data, mut pipe)| {
                std::thread::spawn(move || {
                    let r = pipe.write_all(&data);
                    zeroize::Zeroize::zeroize(&mut { data });
                    r
                })
            });
        let mut err_pipe = child.stderr.take();
        let errors = std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(p) = err_pipe.as_mut() {
                let _ = p.read_to_end(&mut b);
            }
            b
        });
        let out = child
            .wait_with_output()
            .map_err(|e| fail(None, e.to_string()))?;
        if let Some(w) = writer {
            let _ = w.join();
        }
        let errors = errors.join().unwrap_or_default();
        if out.status.success() {
            // Without a second copy in memory: the answer can be a key.
            return Ok(String::from_utf8(out.stdout)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()));
        }
        let text = String::from_utf8_lossy(&errors);
        let short: String = text.trim().chars().take(400).collect();
        Err(fail(
            out.status.code(),
            if short.is_empty() {
                out.status.to_string()
            } else {
                short
            },
        ))
    }
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use std::cell::RefCell;

    type Answer = Box<dyn Fn(&str) -> Option<Result<String, i32>>>;

    /// Records the command lines; `answer` may give output or an exit code for one.
    #[derive(Default)]
    pub struct Recorder {
        pub lines: RefCell<Vec<String>>,
        pub answer: Option<Answer>,
    }
    impl Runner for Recorder {
        fn run(
            &self,
            program: &'static str,
            args: &[&str],
            _input: Option<&[u8]>,
        ) -> Result<String, CmdError> {
            let line = format!("{program} {}", args.join(" "));
            self.lines.borrow_mut().push(line.clone());
            match self.answer.as_ref().and_then(|a| a(&line)) {
                Some(Err(c)) => Err(CmdError {
                    program,
                    code: Some(c),
                    message: "failed".into(),
                }),
                Some(Ok(s)) => Ok(s),
                None => Ok(String::new()),
            }
        }
    }
}
