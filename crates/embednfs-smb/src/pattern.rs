//! MS-FSA 2.1.4.4 search expressions. State buffers are reused for the page.
pub(crate) struct NamePattern {
    tokens: Vec<char>,
    all: bool,
    case_sensitive: bool,
    states: Vec<bool>,
    next: Vec<bool>,
}
impl NamePattern {
    pub(crate) fn new(pattern: Option<&str>, case_sensitive: bool) -> Self {
        let pattern = pattern.unwrap_or("*");
        let all = pattern == "*";
        let tokens: Vec<_> = pattern.chars().collect();
        let count = if all { 0 } else { tokens.len() + 1 };
        Self {
            tokens,
            all,
            case_sensitive,
            states: vec![false; count],
            next: vec![false; count],
        }
    }
    #[expect(
        clippy::indexing_slicing,
        reason = "Both buffers have one entry per token plus a terminal entry for every nontrivial pattern."
    )]
    pub(crate) fn matches(&mut self, name: &str) -> bool {
        if self.all {
            return true;
        }
        let last_dot = name.rfind('.');
        self.states.fill(false);
        self.states[0] = true;
        for (offset, c) in name.char_indices() {
            self.next.fill(false);
            for (i, &p) in self.tokens.iter().enumerate() {
                if !self.states[i] {
                    continue;
                }
                match p {
                    '*' | '<' => {
                        self.states[i + 1] = true;
                        if p == '*' || Some(offset) != last_dot {
                            self.next[i] = true
                        }
                    }
                    '>' if c == '.' => self.states[i + 1] = true,
                    '?' | '>' => self.next[i + 1] = true,
                    '"' if c == '.' => self.next[i + 1] = true,
                    literal
                        if literal == c
                            || (!self.case_sensitive
                                && literal.to_uppercase().eq(c.to_uppercase())) =>
                    {
                        self.next[i + 1] = true
                    }
                    _ => {}
                }
            }
            std::mem::swap(&mut self.states, &mut self.next);
        }
        for (i, &p) in self.tokens.iter().enumerate() {
            if self.states[i] && matches!(p, '*' | '<' | '>' | '"') {
                self.states[i + 1] = true;
            }
        }
        self.states[self.tokens.len()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_wildcards_and_case_policy() {
        let mut expression = NamePattern::new(Some("<.TXT"), false);
        assert!(expression.matches("one.two.txt"));
        assert!(!expression.matches("one.txt.bak"));
        assert!(expression.matches("three.TXT"));
        assert!(NamePattern::new(Some("a>\""), true).matches("a"));
        assert!(NamePattern::new(Some("a>\""), true).matches("ab."));
        assert!(!NamePattern::new(Some("*.TXT"), true).matches("one.txt"));
    }
}
