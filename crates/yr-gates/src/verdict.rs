//! Common verdict type and exit-code contract.

pub const EXIT_PASS: u8 = 0;
pub const EXIT_BLOCK: u8 = 10;
pub const EXIT_FAIL_CLOSED: u8 = 11;
pub const EXIT_MALFORMED: u8 = 12;
pub const EXIT_SANDBOX: u8 = 13;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub exit: u8,
    pub code: &'static str,
}

impl Verdict {
    pub const fn pass() -> Self {
        Verdict {
            exit: EXIT_PASS,
            code: "PASS",
        }
    }
    pub const fn block(code: &'static str) -> Self {
        Verdict {
            exit: EXIT_BLOCK,
            code,
        }
    }
    pub const fn deny(code: &'static str) -> Self {
        Verdict {
            exit: EXIT_FAIL_CLOSED,
            code,
        }
    }
    pub const fn malformed(code: &'static str) -> Self {
        Verdict {
            exit: EXIT_MALFORMED,
            code,
        }
    }
    pub const fn sandbox(code: &'static str) -> Self {
        Verdict {
            exit: EXIT_SANDBOX,
            code,
        }
    }
    pub const fn is_pass(&self) -> bool {
        self.exit == EXIT_PASS
    }
}
