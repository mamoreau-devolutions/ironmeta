//! The WQL the server evaluates: `SELECT * | p1, p2 FROM Class [WITHIN n] [WHERE condition]`, where a condition
//! combines with `OR`, `AND`, `NOT` and parentheses the comparisons `p = | <> | != | < | <= | > | >= literal`
//! (either side may be the property), `p [NOT] LIKE 'pattern'` (`%`, `_`, `[a-z]`, `[^x]`), `p IS [NOT] NULL` and
//! `p ISA 'Class'`; `p` may be a path into embedded instances (`TargetInstance.Name`). Literals are quoted strings
//! (with `\` escapes), numbers, `TRUE`, `FALSE` and `NULL`. Values compare as numbers when both sides are numbers,
//! else as text, case-insensitively, as WMI compares strings. And `ASSOCIATORS OF {path}` / `REFERENCES OF {path}`
//! with `WHERE AssocClass = A ResultClass = C Role = R ResultRole = S` (any of them, in any order).

use ironwmi_wsman::{Instance, Value};

use crate::repository::{is_of, value_text};

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Query {
    /// `None` for `*`.
    pub(crate) properties: Option<Vec<String>>,
    pub(crate) class: String,
    /// The `WHERE` condition; `None` selects every instance.
    pub(crate) filter: Option<Condition>,
}

/// A literal of a condition.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Literal {
    Text(String),
    Number(f64),
    Bool(bool),
    Null,
}

/// A comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operator {
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
}

impl Operator {
    fn parse(token: &str) -> Option<Self> {
        Some(match token {
            "=" => Self::Equal,
            "<>" | "!=" => Self::NotEqual,
            "<" => Self::Less,
            "<=" => Self::LessOrEqual,
            ">" => Self::Greater,
            ">=" => Self::GreaterOrEqual,
            _ => return None,
        })
    }

    /// The operator with its operands swapped (`1 < p` is `p > 1`).
    fn swapped(self) -> Self {
        match self {
            Self::Less => Self::Greater,
            Self::LessOrEqual => Self::GreaterOrEqual,
            Self::Greater => Self::Less,
            Self::GreaterOrEqual => Self::LessOrEqual,
            other => other,
        }
    }

    fn holds(self, ordering: core::cmp::Ordering) -> bool {
        use core::cmp::Ordering::{Equal, Greater, Less};
        match self {
            Self::Equal => ordering == Equal,
            Self::NotEqual => ordering != Equal,
            Self::Less => ordering == Less,
            Self::LessOrEqual => ordering != Greater,
            Self::Greater => ordering == Greater,
            Self::GreaterOrEqual => ordering != Less,
        }
    }
}

/// A `WHERE` condition.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Condition {
    Or(Vec<Condition>),
    And(Vec<Condition>),
    Not(Box<Condition>),
    Compare(String, Operator, Literal),
    Like(String, String),
    IsNull(String),
    Isa(String, String),
}

/// Splits into tokens: quoted literals (kept with a leading `'`, escapes resolved), `,`, `(`, `)`, comparison
/// operators, and words.
fn tokens(text: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else if matches!(c, ',' | '(' | ')' | '=') {
            out.push(c.to_string());
            chars.next();
        } else if matches!(c, '<' | '>' | '!') {
            chars.next();
            let mut operator = c.to_string();
            if let Some(&next) = chars.peek()
                && (next == '=' || (c == '<' && next == '>'))
            {
                operator.push(next);
                chars.next();
            }
            if operator == "!" {
                return None;
            }
            out.push(operator);
        } else if c == '\'' || c == '"' {
            chars.next();
            let mut literal = String::from("'");
            loop {
                match chars.next()? {
                    '\\' => literal.push(chars.next()?),
                    d if d == c => break,
                    d => literal.push(d),
                }
            }
            out.push(literal);
        } else {
            let mut word = String::new();
            while let Some(&d) = chars.peek() {
                if d.is_whitespace() || matches!(d, ',' | '(' | ')' | '=' | '<' | '>' | '!' | '\'' | '"') {
                    break;
                }
                word.push(d);
                chars.next();
            }
            out.push(word);
        }
    }
    Some(out)
}

fn is_keyword(token: &str, keyword: &str) -> bool {
    token.eq_ignore_ascii_case(keyword)
}

/// Reads a `SELECT` query; `None` for another kind of query or an invalid one.
pub(crate) fn parse(text: &str) -> Option<Query> {
    let tokens = tokens(text)?;
    let mut position = 0;
    let next = |position: &mut usize| {
        let token = tokens.get(*position).map(String::as_str);
        *position += 1;
        token
    };
    if !is_keyword(next(&mut position)?, "SELECT") {
        return None;
    }
    let mut properties = Vec::new();
    loop {
        let token = next(&mut position)?;
        if is_keyword(token, "FROM") {
            break;
        }
        if token != "," {
            properties.push(token.to_owned());
        }
    }
    if properties.is_empty() {
        return None;
    }
    let properties = (properties != ["*"]).then_some(properties);
    let class = next(&mut position)?.to_owned();
    let mut filter = None;
    while let Some(token) = next(&mut position) {
        if is_keyword(token, "WITHIN") {
            next(&mut position)?.parse::<f64>().ok()?;
        } else if is_keyword(token, "WHERE") && filter.is_none() {
            let mut parser = Parser {
                tokens: &tokens,
                position,
                depth: 0,
            };
            filter = Some(parser.or()?);
            position = parser.position;
        } else {
            return None;
        }
    }
    Some(Query {
        properties,
        class,
        filter,
    })
}

/// The condition grammar, by precedence: `OR`, then `AND`, then `NOT`, then a predicate or parentheses.
struct Parser<'a> {
    tokens: &'a [String],
    position: usize,
    /// `NOT` and parentheses entered: bounded by [`MAX_NESTING`], as each one recurses.
    depth: usize,
}

/// The deepest nesting of `NOT` and parentheses a condition may have.
const MAX_NESTING: usize = 64;

impl Parser<'_> {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.position).map(String::as_str)
    }

    fn next(&mut self) -> Option<&str> {
        let token = self.tokens.get(self.position).map(String::as_str);
        self.position += 1;
        token
    }

    fn eat(&mut self, keyword: &str) -> bool {
        let found = self.peek().is_some_and(|t| is_keyword(t, keyword));
        if found {
            self.position += 1;
        }
        found
    }

    fn or(&mut self) -> Option<Condition> {
        let mut terms = vec![self.and()?];
        while self.eat("OR") {
            terms.push(self.and()?);
        }
        Some(if terms.len() == 1 {
            terms.remove(0)
        } else {
            Condition::Or(terms)
        })
    }

    fn and(&mut self) -> Option<Condition> {
        let mut terms = vec![self.not()?];
        while self.eat("AND") {
            terms.push(self.not()?);
        }
        Some(if terms.len() == 1 {
            terms.remove(0)
        } else {
            Condition::And(terms)
        })
    }

    fn not(&mut self) -> Option<Condition> {
        let nested = self
            .peek()
            .is_some_and(|token| token == "(" || is_keyword(token, "NOT"));
        if !nested {
            return self.predicate();
        }
        if self.depth >= MAX_NESTING {
            return None;
        }
        self.depth += 1;
        let condition = if self.eat("NOT") {
            self.not().map(|inner| Condition::Not(Box::new(inner)))
        } else {
            self.position += 1;
            self.or().and_then(|inner| (self.next()? == ")").then_some(inner))
        };
        self.depth -= 1;
        condition
    }

    fn predicate(&mut self) -> Option<Condition> {
        let left = self.next()?.to_owned();
        let token = self.next()?.to_owned();
        if let Some(operator) = Operator::parse(&token) {
            let right = self.next()?.to_owned();
            return match (literal(&left), literal(&right)) {
                (None, Some(value)) if is_path(&left) => Some(Condition::Compare(left, operator, value)),
                (Some(value), None) if is_path(&right) => Some(Condition::Compare(right, operator.swapped(), value)),
                _ => None,
            };
        }
        if !is_path(&left) {
            return None;
        }
        if is_keyword(&token, "IS") {
            let negated = self.eat("NOT");
            if !self.eat("NULL") {
                return None;
            }
            let condition = Condition::IsNull(left);
            return Some(if negated {
                Condition::Not(Box::new(condition))
            } else {
                condition
            });
        }
        let negated = is_keyword(&token, "NOT");
        let token = if negated { self.next()?.to_owned() } else { token };
        if is_keyword(&token, "LIKE") {
            let Some(Literal::Text(pattern)) = literal(self.next()?) else {
                return None;
            };
            let condition = Condition::Like(left, pattern);
            return Some(if negated {
                Condition::Not(Box::new(condition))
            } else {
                condition
            });
        }
        if is_keyword(&token, "ISA") && !negated {
            let class = self.next()?;
            let class = class.strip_prefix('\'').unwrap_or(class).to_owned();
            return Some(Condition::Isa(left, class));
        }
        None
    }
}

/// A literal token, or `None` for a name.
fn literal(token: &str) -> Option<Literal> {
    if let Some(text) = token.strip_prefix('\'') {
        return Some(Literal::Text(text.to_owned()));
    }
    if is_keyword(token, "TRUE") {
        return Some(Literal::Bool(true));
    }
    if is_keyword(token, "FALSE") {
        return Some(Literal::Bool(false));
    }
    if is_keyword(token, "NULL") {
        return Some(Literal::Null);
    }
    number(token).map(Literal::Number)
}

fn number(text: &str) -> Option<f64> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        #[expect(clippy::cast_precision_loss, reason = "WQL compares numbers as reals")]
        return u64::from_str_radix(hex, 16).ok().map(|n| n as f64);
    }
    let first = text.chars().next()?;
    if !(first.is_ascii_digit() || first == '-' || first == '+' || first == '.') {
        return None;
    }
    text.parse::<f64>().ok().filter(|n| n.is_finite())
}

/// A property name or a path through embedded instances.
fn is_path(token: &str) -> bool {
    token
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && token.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

/// An `ASSOCIATORS OF` or `REFERENCES OF` query.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct AssociationQuery {
    /// `true` for `ASSOCIATORS OF` (the associated instances), `false` for `REFERENCES OF` (the associations).
    pub(crate) associators: bool,
    /// The class of the object.
    pub(crate) class: String,
    /// Its key values (none for a singleton, `Class=@`).
    pub(crate) selectors: Vec<(String, String)>,
    pub(crate) association_class: Option<String>,
    pub(crate) result_class: Option<String>,
    pub(crate) role: Option<String>,
    pub(crate) result_role: Option<String>,
}

/// Reads an `ASSOCIATORS OF` or `REFERENCES OF` query; `None` for another kind of query or an invalid one.
pub(crate) fn parse_association(text: &str) -> Option<AssociationQuery> {
    let text = text.trim_start();
    let (keyword, rest) = text.split_once(char::is_whitespace)?;
    let associators = if keyword.eq_ignore_ascii_case("ASSOCIATORS") {
        true
    } else if keyword.eq_ignore_ascii_case("REFERENCES") {
        false
    } else {
        return None;
    };
    let rest = rest.trim_start();
    let rest = rest
        .get(..2)
        .filter(|of| of.eq_ignore_ascii_case("OF"))
        .and_then(|_| rest.get(2..))?;
    let rest = rest.trim_start().strip_prefix('{')?;
    // The path ends at the first `}` outside a quoted value.
    let mut quote = None;
    let mut escaped = false;
    let end = rest.char_indices().find_map(|(i, c)| {
        match c {
            _ if escaped => escaped = false,
            '\\' if quote.is_some() => escaped = true,
            '"' | '\'' if quote.is_none() => quote = Some(c),
            _ if quote == Some(c) => quote = None,
            '}' if quote.is_none() => return Some(i),
            _ => {}
        }
        None
    })?;
    let (class, selectors) = parse_object_path(rest.get(..end)?)?;
    let mut query = AssociationQuery {
        associators,
        class,
        selectors,
        ..AssociationQuery::default()
    };
    let tokens = tokens(rest.get(end + 1..)?)?;
    let mut it = tokens.iter().map(String::as_str);
    match it.next() {
        None => return Some(query),
        Some(w) if w.eq_ignore_ascii_case("WHERE") => {}
        Some(_) => return None,
    }
    while let Some(name) = it.next() {
        let slot = match name.to_ascii_lowercase().as_str() {
            "assocclass" if associators => &mut query.association_class,
            "resultclass" => &mut query.result_class,
            "role" => &mut query.role,
            "resultrole" if associators => &mut query.result_role,
            _ => return None,
        };
        if it.next()? != "=" {
            return None;
        }
        let value = it.next()?;
        *slot = Some(value.strip_prefix('\'').unwrap_or(value).to_owned());
    }
    Some(query)
}

/// Reads a WMI object path: `[\\server\namespace:]Class.Key="value",Key2=2`, `Class="value"` (a single
/// unnamed key, returned with an empty name) or `Class=@`. Single quotes do as well.
pub(crate) fn parse_object_path(path: &str) -> Option<(String, Vec<(String, String)>)> {
    let path = path.trim();
    // A namespace prefix (`\\server\namespace:` or `namespace:`) ends at the first `:` before any key.
    let path = match path.find([':', '.', '=']) {
        _ if path.starts_with(['\\', '/']) => path.split_once(':')?.1,
        Some(i) if path.get(i..)?.starts_with(':') => path.get(i + 1..)?,
        _ => path,
    };
    let Some(i) = path.find(['.', '=']) else {
        return (!path.is_empty()).then(|| (path.to_owned(), Vec::new()));
    };
    let (class, mut keys) = path.split_at_checked(i)?;
    let class = class.trim().to_owned();
    if keys.trim() == "=@" {
        return Some((class, Vec::new()));
    }
    let mut selectors = Vec::new();
    while !keys.is_empty() {
        // `.Name=` (first key), `,Name=`, or `=` for a single unnamed key.
        let name = if let Some(rest) = keys.strip_prefix('=') {
            keys = rest;
            String::new()
        } else {
            let rest = keys.strip_prefix(['.', ','])?;
            let (name, rest) = rest.split_once('=')?;
            keys = rest;
            name.trim().to_owned()
        };
        let quote = keys.chars().next().filter(|c| matches!(c, '"' | '\''));
        let value = if let Some((quote, rest)) = quote.and_then(|q| Some((q, keys.strip_prefix(q)?))) {
            let mut value = String::new();
            let mut chars = rest.char_indices();
            let mut end = None;
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => value.push(chars.next()?.1),
                    c if c == quote => {
                        end = Some(i + 1);
                        break;
                    }
                    c => value.push(c),
                }
            }
            keys = rest.get(end?..)?;
            value
        } else {
            let (value, rest) = keys.split_at_checked(keys.find(',').unwrap_or(keys.len()))?;
            keys = rest;
            value.trim().to_owned()
        };
        selectors.push((name, value));
    }
    Some((class, selectors))
}

impl Query {
    /// Whether `instance` meets the condition.
    pub(crate) fn selects(&self, instance: &Instance) -> bool {
        self.filter.as_ref().is_none_or(|condition| condition.holds(instance))
    }

    /// The selected properties of `instance`: all of them for `*`, else an `XmlFragment` (no class name).
    pub(crate) fn project(&self, instance: &Instance) -> Instance {
        match &self.properties {
            None => instance.clone(),
            Some(names) => Instance {
                class_name: None,
                properties: names
                    .iter()
                    .filter_map(|n| instance.get(n).map(|v| (n.clone(), v.clone())))
                    .collect(),
                resource_uri: None,
                reference: None,
            },
        }
    }
}

/// The value at `path` (`TargetInstance.Name` looks into embedded instances); `None` when a part is missing.
fn resolve<'a>(instance: &'a Instance, path: &str) -> Option<&'a Value> {
    let mut current = instance;
    let mut parts = path.split('.').peekable();
    while let Some(part) = parts.next() {
        let value = current.get(part)?;
        if parts.peek().is_none() {
            return Some(value);
        }
        let Value::Instance(inner) = value else { return None };
        current = inner;
    }
    None
}

impl Condition {
    fn holds(&self, instance: &Instance) -> bool {
        match self {
            Self::Or(terms) => terms.iter().any(|t| t.holds(instance)),
            Self::And(terms) => terms.iter().all(|t| t.holds(instance)),
            Self::Not(inner) => !inner.holds(instance),
            Self::IsNull(path) => resolve(instance, path).is_none_or(|v| *v == Value::Null),
            Self::Isa(path, class) => {
                matches!(resolve(instance, path), Some(Value::Instance(inner)) if is_of(inner, class))
            }
            Self::Like(path, pattern) => resolve(instance, path)
                .and_then(value_text)
                .is_some_and(|text| like(text, pattern)),
            Self::Compare(path, operator, literal) => {
                let value = resolve(instance, path).filter(|v| **v != Value::Null);
                compare(value, *operator, literal)
            }
        }
    }
}

/// A comparison as WMI evaluates it: with `NULL`, only `= NULL` (and `<> NULL`) of an absent value hold.
fn compare(value: Option<&Value>, operator: Operator, literal: &Literal) -> bool {
    let Some(value) = value else {
        return *literal == Literal::Null && operator == Operator::Equal;
    };
    let Some(text) = value_text(value) else {
        return false;
    };
    let ordering = match literal {
        Literal::Null => return operator == Operator::NotEqual,
        Literal::Bool(b) => {
            let Some(value) = parse_bool(text) else { return false };
            value.cmp(b)
        }
        Literal::Number(n) => match number(text) {
            Some(value) => match value.partial_cmp(n) {
                Some(ordering) => ordering,
                None => return false,
            },
            None => return false,
        },
        Literal::Text(literal) => match (number(text), number(literal)) {
            (Some(a), Some(b)) => match a.partial_cmp(&b) {
                Some(ordering) => ordering,
                None => return false,
            },
            _ => text.to_lowercase().cmp(&literal.to_lowercase()),
        },
    };
    operator.holds(ordering)
}

fn parse_bool(text: &str) -> Option<bool> {
    if text.eq_ignore_ascii_case("true") || text == "1" {
        Some(true)
    } else if text.eq_ignore_ascii_case("false") || text == "0" {
        Some(false)
    } else {
        None
    }
}

/// `LIKE`: `%` any run, `_` one character, `[abc]` / `[a-z]` / `[^x]` a set; case-insensitive.
fn like(text: &str, pattern: &str) -> bool {
    let text: Vec<char> = text.to_lowercase().chars().collect();
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    like_from(&text, &pattern)
}

/// One element of a `LIKE` pattern.
enum LikeToken {
    /// `%`
    Any,
    /// `_`
    One,
    /// `[...]`: ranges and single characters, negated with `^`.
    Set {
        negated: bool,
        items: Vec<(char, char)>,
    },
    Literal(char),
}

impl LikeToken {
    fn matches(&self, c: char) -> bool {
        match self {
            Self::Any | Self::One => true,
            Self::Set { negated, items } => items.iter().any(|(low, high)| (*low..=*high).contains(&c)) != *negated,
            Self::Literal(literal) => *literal == c,
        }
    }
}

fn like_tokens(pattern: &[char]) -> Vec<LikeToken> {
    let mut tokens = Vec::new();
    let mut rest = pattern;
    // What follows the last `]`: there, the end of a set is not looked for again.
    let after_last = pattern
        .iter()
        .rposition(|&c| c == ']')
        .map_or(pattern.len(), |last| pattern.len() - last - 1);
    while let Some((&first, after)) = rest.split_first() {
        rest = after;
        tokens.push(match first {
            '%' => LikeToken::Any,
            '_' => LikeToken::One,
            '[' if after.len() <= after_last => LikeToken::Literal('['),
            '[' => match after.iter().position(|&c| c == ']') {
                // Without `]`, the bracket is a character of its own.
                None => LikeToken::Literal('['),
                Some(close) => {
                    let (negated, set) = match &after[..close] {
                        ['^', set @ ..] => (true, set),
                        set => (false, set),
                    };
                    let mut items = Vec::new();
                    let mut i = 0;
                    while let Some(&low) = set.get(i) {
                        if set.get(i + 1) == Some(&'-')
                            && let Some(&high) = set.get(i + 2)
                        {
                            items.push((low, high));
                            i += 3;
                        } else {
                            items.push((low, low));
                            i += 1;
                        }
                    }
                    rest = &after[close + 1..];
                    LikeToken::Set { negated, items }
                }
            },
            literal => LikeToken::Literal(literal),
        });
    }
    tokens
}

/// Whether `pattern` matches all of `text`, in time proportional to their product: `matched[j]` says
/// whether the tokens so far match the first `j` characters.
fn like_from(text: &[char], pattern: &[char]) -> bool {
    let mut matched = vec![false; text.len() + 1];
    matched[0] = true;
    for token in like_tokens(pattern) {
        let mut next = vec![false; text.len() + 1];
        if let LikeToken::Any = token {
            let mut any = false;
            for (slot, was) in next.iter_mut().zip(&matched) {
                any |= *was;
                *slot = any;
            }
        } else {
            for (j, c) in text.iter().enumerate() {
                next[j + 1] = matched[j] && token.matches(*c);
            }
        }
        matched = next;
    }
    matched[text.len()]
}

#[cfg(test)]
mod tests {
    use ironwmi_wsman::Value;

    use super::*;

    fn process(name: &str, handle: &str, priority: &str) -> Instance {
        Instance::new("Win32_Process", "")
            .with("Name", Value::Text(name.into()))
            .with("Handle", Value::Text(handle.into()))
            .with("Priority", Value::Text(priority.into()))
            .with("ExecutablePath", Value::Null)
    }

    #[test]
    fn like_does_not_backtrack_exponentially() {
        let name = "a".repeat(200);
        let pattern = format!("{}b", "%".repeat(100));
        let started = std::time::Instant::now();
        assert!(!like(&name, &pattern));
        assert!(like(&name, &format!("{}a", "%".repeat(100))));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        // A million `%` used to recurse once each.
        assert!(like("", &"%".repeat(1_000_000)));
    }

    // Each `[` without its end looked for it in the rest of the pattern.
    #[test]
    fn like_reads_open_brackets_once() {
        let started = std::time::Instant::now();
        assert!(!like("a", &"[".repeat(1_000_000)));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn like_keeps_its_semantics() {
        assert!(like("Notepad.exe", "note%.EXE"));
        assert!(like("abc", "a_c"));
        assert!(!like("ac", "a_c"));
        assert!(like("b1", "[a-c][0-9]"));
        assert!(!like("d1", "[a-c]1"));
        assert!(like("d1", "[^a-c]1"));
        assert!(like("[x", "[x"));
        assert!(like("", "%"));
        assert!(!like("x", ""));
    }

    #[test]
    fn deep_nesting_is_refused() {
        let nots = format!("SELECT * FROM X WHERE {}a=1", "NOT ".repeat(100_000));
        assert!(parse(&nots).is_none());
        let parens = format!(
            "SELECT * FROM X WHERE {}a=1{}",
            "(".repeat(100_000),
            ")".repeat(100_000)
        );
        assert!(parse(&parens).is_none());
        let shallow = format!("SELECT * FROM X WHERE {}a=1{}", "(".repeat(10), ")".repeat(10));
        assert!(parse(&shallow).is_some());
    }

    fn selects(query: &str, instance: &Instance) -> bool {
        parse(query).unwrap_or_else(|| panic!("{query}")).selects(instance)
    }

    #[test]
    fn queries() {
        let q = parse("SELECT Name, ProcessId FROM Win32_Process WHERE Name = 'cmd.exe' AND Handle=\"4\"").unwrap();
        assert_eq!(q.class, "Win32_Process");
        assert_eq!(q.properties, Some(vec!["Name".into(), "ProcessId".into()]));
        assert!(q.selects(&process("CMD.EXE", "4", "8")));
        assert!(!q.selects(&process("cmd.exe", "5", "8")));
        let event = parse(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' \
             AND TargetInstance.Name = 'cmd.exe'",
        )
        .unwrap();
        assert_eq!(event.properties, None);
        let instance = Instance::new("__InstanceCreationEvent", "")
            .with("TargetInstance", Value::Instance(process("CMD.EXE", "4", "8")));
        assert!(event.selects(&instance));
        let service = Instance::new("__InstanceCreationEvent", "").with(
            "TargetInstance",
            Value::Instance(Instance::new("Win32_Service", "").with("Name", Value::Text("cmd.exe".into()))),
        );
        assert!(!event.selects(&service), "ISA is evaluated");
        for invalid in [
            "SELECT * FROM X WHERE",
            "SELECT * FROM X WHERE A >",
            "SELECT * FROM X WHERE (A = 1",
            "SELECT * FROM X WHERE A = 'open",
            "SELECT * FROM X WHERE 1 = 1",
            "SELECT FROM X",
            "SELECT * FROM X WHERE A LIKE 3",
            "SELECT * FROM X WITHIN WHERE A = 1",
        ] {
            assert!(parse(invalid).is_none(), "{invalid}");
        }
    }

    #[test]
    fn conditions() {
        let p = process("svchost.exe", "100", "8");
        assert!(selects("SELECT * FROM Win32_Process WHERE Handle > 99", &p));
        assert!(
            selects("SELECT * FROM Win32_Process WHERE Handle >= '100'", &p),
            "numbers in quotes"
        );
        assert!(!selects("SELECT * FROM Win32_Process WHERE Handle < 100", &p));
        assert!(
            selects("SELECT * FROM Win32_Process WHERE 50 < Handle", &p),
            "swapped operands"
        );
        assert!(selects(
            "SELECT * FROM Win32_Process WHERE Handle <> 4 AND Priority != 9",
            &p
        ));
        assert!(selects("SELECT * FROM Win32_Process WHERE Handle = 0x64", &p));
        assert!(selects(
            "SELECT * FROM Win32_Process WHERE Name = 'x' OR Handle = 100",
            &p
        ));
        assert!(!selects(
            "SELECT * FROM Win32_Process WHERE Name = 'x' OR Handle = 4",
            &p
        ));
        assert!(selects("SELECT * FROM Win32_Process WHERE NOT Name = 'x'", &p));
        assert!(
            selects(
                "SELECT * FROM Win32_Process WHERE (Name = 'x' OR Name = 'svchost.exe') AND Priority = 8",
                &p
            ),
            "parentheses"
        );
        assert!(
            !selects(
                "SELECT * FROM Win32_Process WHERE Name = 'x' OR Name = 'svchost.exe' AND Priority = 9",
                &p
            ),
            "AND binds tighter than OR"
        );
        assert!(
            selects("SELECT * FROM Win32_Process WHERE Name > 'abc'", &p),
            "text order"
        );
        assert!(selects("SELECT * FROM Win32_Process WHERE ExecutablePath IS NULL", &p));
        assert!(selects("SELECT * FROM Win32_Process WHERE Missing IS NULL", &p));
        assert!(selects("SELECT * FROM Win32_Process WHERE Name IS NOT NULL", &p));
        assert!(selects("SELECT * FROM Win32_Process WHERE ExecutablePath = NULL", &p));
        assert!(
            !selects("SELECT * FROM Win32_Process WHERE ExecutablePath <> 'a'", &p),
            "NULL compares false"
        );
        assert!(selects(
            "SELECT * FROM Win32_Process WHERE Name = 'it\\'s' OR Name LIKE 'SVC%'",
            &p
        ));
        let flag = Instance::new("Win32_Service", "").with("Started", Value::Text("true".into()));
        assert!(selects("SELECT * FROM Win32_Service WHERE Started = TRUE", &flag));
        assert!(!selects("SELECT * FROM Win32_Service WHERE Started = FALSE", &flag));
    }

    #[test]
    fn like_patterns() {
        for (text, pattern, expected) in [
            ("svchost.exe", "svc%", true),
            ("svchost.exe", "%.EXE", true),
            ("svchost.exe", "%host%", true),
            ("svchost.exe", "s_chost.exe", true),
            ("svchost.exe", "s_host.exe", false),
            ("cmd", "[abc]md", true),
            ("dmd", "[a-c]md", false),
            ("dmd", "[^a-c]md", true),
            ("cmd", "[^c]md", false),
            ("", "%", true),
            ("a", "", false),
            ("[x", "[x", true),
        ] {
            assert_eq!(like(text, pattern), expected, "{text} LIKE {pattern}");
        }
        let p = process("svchost.exe", "100", "8");
        assert!(selects("SELECT * FROM Win32_Process WHERE Name NOT LIKE 'cmd%'", &p));
        assert!(!selects("SELECT * FROM Win32_Process WHERE NOT Name LIKE '%HOST%'", &p));
    }

    #[test]
    fn association_queries() {
        let q = parse_association(
            r#"ASSOCIATORS OF {Win32_Service.Name="a } b"} WHERE AssocClass = Win32_DependentService Role=Dependent"#,
        )
        .unwrap();
        assert!(q.associators);
        assert_eq!(q.class, "Win32_Service");
        assert_eq!(q.selectors, [("Name".to_owned(), "a } b".to_owned())]);
        assert_eq!(q.association_class.as_deref(), Some("Win32_DependentService"));
        assert_eq!(q.role.as_deref(), Some("Dependent"));
        let q = parse_association(r#"references of {\\\\.\\root\\cimv2:Disk.Id="C:\\",N=2}"#).unwrap();
        assert!(!q.associators);
        assert_eq!(q.class, "Disk");
        assert_eq!(
            q.selectors,
            [("Id".to_owned(), "C:\\".to_owned()), ("N".to_owned(), "2".to_owned())]
        );
        let q = parse_association(r#"REFERENCES OF {Disk.Id='a } \' "',N='2'} WHERE Role = A"#).unwrap();
        assert_eq!(
            q.selectors,
            [("Id".into(), r#"a } ' ""#.into()), ("N".into(), "2".into())]
        );
        assert_eq!(q.role.as_deref(), Some("A"));
        assert_eq!(parse_association("ASSOCIATORS OF {Os=@}").unwrap().selectors, []);
        assert!(parse_association("REFERENCES OF {X=@} WHERE ResultRole = A").is_none());
        assert!(parse_association("SELECT * FROM X").is_none());
        assert_eq!(
            parse_object_path(r#"Win32_Process="4""#).unwrap(),
            ("Win32_Process".to_owned(), vec![(String::new(), "4".to_owned())])
        );
    }
}
