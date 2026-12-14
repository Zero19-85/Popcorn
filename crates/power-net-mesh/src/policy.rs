//! The Ring-0 telemetry blackhole: a first-match rule table.
//!
//! Every packet the mesh sends or receives is judged here *before* it is
//! handed to the device (transmit) or to a lane (receive), on the exact bytes
//! involved: the plaintext payload of an outgoing frame (sealing happens
//! after the verdict, from the same kernel copy) and the decoded payload of
//! an incoming one. A rule matches on direction, the remote endpoint
//! (prefix and port range), the IP protocol and an optional payload pattern
//! (ASCII case-insensitive substring); the first matching rule decides, and
//! a packet no rule matches is allowed.
//!
//! [`PolicyTable::with_defaults`] installs the built-in blackhole for
//! well-known telemetry sinks: OTLP collectors (4317-4318), StatsD /
//! DogStatsD (8125-8126), Zipkin (9411), and payloads naming `telemetry` or
//! `analytics/collect`. An *authorized* destination is opened with an
//! `Allow` rule inserted in front (`net.policy` with `first`).
//!
//! Ring 3 (a user-space network service through `/dev/aetherion-net`) may only
//! *tighten* the table: [`PolicyTable::add_user`] takes block rules only, at
//! most [`MAX_USER_RULES`] of them, and [`PolicyTable::remove_user`] removes
//! only rules Ring 3 added. Built-in rules are never removable.

use alloc::vec::Vec;

use crate::proto::Endpoint;

/// Most rules in a table.
pub const MAX_RULES: usize = 64;
/// Longest payload pattern.
pub const MAX_PATTERN: usize = 64;
/// Rules Ring 3 may hold in a table at once.
pub const MAX_USER_RULES: usize = 32;

/// Which packets a rule applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Transmitted.
    Out,
    /// Received.
    In,
    /// Both.
    Both,
}

impl Direction {
    /// From the wire code (0 out, 1 in, 2 both).
    pub fn from_code(c: u64) -> Option<Self> {
        match c {
            0 => Some(Self::Out),
            1 => Some(Self::In),
            2 => Some(Self::Both),
            _ => None,
        }
    }
}

/// What a rule does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Let the packet through.
    Allow,
    /// Drop it in Ring 0 (audited).
    Block,
}

/// A rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Identity (never reused).
    pub id: u32,
    /// Direction.
    pub dir: Direction,
    /// Remote address prefix.
    pub remote: [u8; 4],
    /// Prefix length (0..=32; 0 matches everything).
    pub prefix: u8,
    /// Remote port range (inclusive).
    pub ports: (u16, u16),
    /// IP protocol (0: any).
    pub proto: u8,
    /// Payload pattern (empty: none).
    pub pattern: Vec<u8>,
    /// Action.
    pub action: Action,
    /// Packets it decided.
    pub hits: u64,
    /// Built in (cannot be removed, only overridden).
    pub builtin: bool,
    /// Added from Ring 3 ([`PolicyTable::add_user`]): a block rule only
    /// Ring 3 may remove again.
    pub user: bool,
}

/// A rule as requested (`net.policy`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSpec {
    /// Direction.
    pub dir: Direction,
    /// Remote address prefix.
    pub remote: [u8; 4],
    /// Prefix length.
    pub prefix: u8,
    /// Remote port range (inclusive).
    pub ports: (u16, u16),
    /// IP protocol (0: any).
    pub proto: u8,
    /// Payload pattern.
    pub pattern: Vec<u8>,
    /// Action.
    pub action: Action,
}

/// The packet being judged.
#[derive(Clone, Copy, Debug)]
pub struct Packet<'a> {
    /// Out (transmit) or In (receive).
    pub dir: Direction,
    /// The far end (destination when sending, source when receiving).
    pub remote: Endpoint,
    /// IP protocol.
    pub proto: u8,
    /// Payload (plaintext).
    pub payload: &'a [u8],
}

/// A decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// What to do.
    pub action: Action,
    /// The rule that decided (`None`: default allow).
    pub rule: Option<u32>,
}

/// Rule-table failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// The table is full.
    Full,
    /// Bad prefix, port range or pattern.
    Invalid,
    /// No such rule, or a built-in one.
    NotFound,
    /// Not Ring 3's to make or remove: an allow rule, or a rule Ring 3 did
    /// not add.
    Denied,
}

fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

impl Rule {
    /// Whether the rule applies to `p`.
    pub fn matches(&self, p: &Packet<'_>) -> bool {
        let dir = self.dir == Direction::Both || self.dir == p.dir;
        let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(self.prefix)) };
        let net = u32::from_be_bytes(self.remote) & mask == u32::from_be_bytes(p.remote.ip) & mask;
        let port = (self.ports.0..=self.ports.1).contains(&p.remote.port);
        let proto = self.proto == 0 || self.proto == p.proto;
        dir && net && port && proto && contains_ci(p.payload, &self.pattern)
    }
}

/// The rule table.
#[derive(Clone, Debug)]
pub struct PolicyTable {
    rules: Vec<Rule>,
    next: u32,
    /// Packets blocked.
    pub blocked: u64,
    /// Packets allowed.
    pub allowed: u64,
}

impl Default for PolicyTable {
    fn default() -> Self {
        Self { rules: Vec::new(), next: 1, blocked: 0, allowed: 0 }
    }
}

/// The built-in telemetry blackhole: (ports, pattern).
pub const BUILTIN: [((u16, u16), &[u8]); 5] = [
    ((4317, 4318), b""),
    ((8125, 8126), b""),
    ((9411, 9411), b""),
    ((0, u16::MAX), b"telemetry"),
    ((0, u16::MAX), b"analytics/collect"),
];

impl PolicyTable {
    /// An empty table (everything allowed).
    pub fn new() -> Self {
        Self::default()
    }

    /// A table holding the built-in telemetry blackhole (rules 1..=5,
    /// outbound, any destination).
    pub fn with_defaults() -> Self {
        let mut t = Self::new();
        for (ports, pattern) in BUILTIN {
            let spec = RuleSpec {
                dir: Direction::Out,
                remote: [0; 4],
                prefix: 0,
                ports,
                proto: 0,
                pattern: pattern.to_vec(),
                action: Action::Block,
            };
            let id = t.add(spec, false).expect("built-in rules fit");
            if let Some(r) = t.rules.iter_mut().find(|r| r.id == id) {
                r.builtin = true;
            }
        }
        t
    }

    /// Add a rule at the end (or in front, `first`); returns its id.
    pub fn add(&mut self, spec: RuleSpec, first: bool) -> Result<u32, PolicyError> {
        if spec.prefix > 32 || spec.ports.0 > spec.ports.1 || spec.pattern.len() > MAX_PATTERN {
            return Err(PolicyError::Invalid);
        }
        if self.rules.len() >= MAX_RULES {
            return Err(PolicyError::Full);
        }
        let id = self.next;
        self.next += 1;
        let r = Rule {
            id,
            dir: spec.dir,
            remote: spec.remote,
            prefix: spec.prefix,
            ports: spec.ports,
            proto: spec.proto,
            pattern: spec.pattern,
            action: spec.action,
            hits: 0,
            builtin: false,
            user: false,
        };
        if first {
            self.rules.insert(0, r);
        } else {
            self.rules.push(r);
        }
        Ok(id)
    }

    /// Remove rule `id` (built-in rules stay).
    pub fn remove(&mut self, id: u32) -> Result<(), PolicyError> {
        let i = self.rules.iter().position(|r| r.id == id && !r.builtin).ok_or(PolicyError::NotFound)?;
        self.rules.remove(i);
        Ok(())
    }

    /// Add a Ring-3 rule (block only, at most [`MAX_USER_RULES`]); returns
    /// its id.
    pub fn add_user(&mut self, spec: RuleSpec, first: bool) -> Result<u32, PolicyError> {
        if spec.action != Action::Block {
            return Err(PolicyError::Denied);
        }
        if self.rules.iter().filter(|r| r.user).count() >= MAX_USER_RULES {
            return Err(PolicyError::Full);
        }
        let id = self.add(spec, first)?;
        if let Some(r) = self.rules.iter_mut().find(|r| r.id == id) {
            r.user = true;
        }
        Ok(id)
    }

    /// Remove Ring-3 rule `id`: `NotFound` if there is no such rule,
    /// `Denied` for a built-in or kernel rule.
    pub fn remove_user(&mut self, id: u32) -> Result<(), PolicyError> {
        let i = self.rules.iter().position(|r| r.id == id).ok_or(PolicyError::NotFound)?;
        if !self.rules[i].user {
            return Err(PolicyError::Denied);
        }
        self.rules.remove(i);
        Ok(())
    }

    /// The rules, in evaluation order.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Judge `p` (first match wins; counted).
    pub fn evaluate(&mut self, p: &Packet<'_>) -> Verdict {
        let v = match self.rules.iter_mut().find(|r| r.matches(p)) {
            Some(r) => {
                r.hits += 1;
                Verdict { action: r.action, rule: Some(r.id) }
            }
            None => Verdict { action: Action::Allow, rule: None },
        };
        match v.action {
            Action::Allow => self.allowed += 1,
            Action::Block => self.blocked += 1,
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(ip: [u8; 4], port: u16, payload: &[u8]) -> Packet<'_> {
        Packet { dir: Direction::Out, remote: Endpoint::new(ip, port), proto: 17, payload }
    }

    #[test]
    fn builtin_blackhole() {
        let mut t = PolicyTable::with_defaults();
        assert_eq!(t.rules().len(), 5);
        let v = |t: &mut PolicyTable, p: Packet<'_>| t.evaluate(&p);
        assert_eq!(v(&mut t, out([10, 0, 0, 9], 4317, b"spans")), Verdict { action: Action::Block, rule: Some(1) });
        assert_eq!(v(&mut t, out([10, 0, 0, 9], 4318, b"")).rule, Some(1));
        assert_eq!(v(&mut t, out([8, 8, 8, 8], 8125, b"x:1|c")).rule, Some(2));
        assert_eq!(v(&mut t, out([1, 2, 3, 4], 9411, b"")).rule, Some(3));
        assert_eq!(v(&mut t, out([1, 2, 3, 4], 443, b"{\"kind\":\"TeLeMeTrY\"}")).rule, Some(4), "case-insensitive");
        assert_eq!(v(&mut t, out([1, 2, 3, 4], 80, b"POST /analytics/collect")).rule, Some(5));
        assert_eq!(v(&mut t, out([1, 2, 3, 4], 6000, b"frame")), Verdict { action: Action::Allow, rule: None });
        // Inbound traffic is not matched by the outbound rules.
        let inbound = Packet { dir: Direction::In, ..out([1, 2, 3, 4], 4317, b"telemetry") };
        assert_eq!(t.evaluate(&inbound).action, Action::Allow);
        assert_eq!((t.blocked, t.allowed), (6, 2));
        assert_eq!(t.rules()[0].hits, 2);
        assert_eq!(t.remove(1), Err(PolicyError::NotFound), "built-in rules stay");
    }

    #[test]
    fn authorized_destinations_and_inbound_rules() {
        let mut t = PolicyTable::with_defaults();
        // Authorize one collector in front of the blackhole.
        let allow = RuleSpec {
            dir: Direction::Out,
            remote: [10, 0, 0, 0],
            prefix: 24,
            ports: (4317, 4317),
            proto: 17,
            pattern: Vec::new(),
            action: Action::Allow,
        };
        let id = t.add(allow, true).unwrap();
        assert_eq!(t.evaluate(&out([10, 0, 0, 77], 4317, b"")).rule, Some(id));
        assert_eq!(t.evaluate(&out([10, 0, 1, 77], 4317, b"")).rule, Some(1), "outside the prefix");
        let tcp = Packet { proto: 6, ..out([10, 0, 0, 77], 4317, b"") };
        assert_eq!(t.evaluate(&tcp).rule, Some(1), "wrong protocol");
        // An inbound pattern rule at the end.
        let beacon = RuleSpec {
            dir: Direction::In,
            remote: [0; 4],
            prefix: 0,
            ports: (0, u16::MAX),
            proto: 0,
            pattern: b"covert-beacon".to_vec(),
            action: Action::Block,
        };
        let b = t.add(beacon, false).unwrap();
        let inbound = Packet { dir: Direction::In, ..out([10, 77, 0, 2], 6001, b"..COVERT-BEACON..") };
        assert_eq!(t.evaluate(&inbound), Verdict { action: Action::Block, rule: Some(b) });
        t.remove(b).unwrap();
        assert_eq!(t.evaluate(&inbound).action, Action::Allow);
        assert_eq!(t.remove(b), Err(PolicyError::NotFound));
        // Validation and capacity.
        let bad = RuleSpec { prefix: 33, ..RuleSpec { pattern: Vec::new(), ..t_spec() } };
        assert_eq!(t.add(bad, false), Err(PolicyError::Invalid));
        assert_eq!(t.add(RuleSpec { ports: (2, 1), ..t_spec() }, false), Err(PolicyError::Invalid));
        assert_eq!(t.add(RuleSpec { pattern: alloc::vec![b'x'; 65], ..t_spec() }, false), Err(PolicyError::Invalid));
        while t.rules().len() < MAX_RULES {
            t.add(t_spec(), false).unwrap();
        }
        assert_eq!(t.add(t_spec(), false), Err(PolicyError::Full));
    }

    #[test]
    fn ring3_rules_only_tighten() {
        let mut t = PolicyTable::with_defaults();
        let allow = RuleSpec { action: Action::Allow, ..t_spec() };
        assert_eq!(t.add_user(allow, true), Err(PolicyError::Denied), "Ring 3 never opens a hole");
        let id = t.add_user(RuleSpec { ports: (9, 9), ..t_spec() }, true).unwrap();
        assert!(t.rules()[0].user && t.rules()[0].id == id, "in front");
        assert_eq!(t.evaluate(&out([10, 0, 2, 100], 9, b"")).rule, Some(id));
        assert_eq!(t.remove_user(1), Err(PolicyError::Denied), "built-in");
        let kernel = t.add(t_spec(), false).unwrap();
        assert_eq!(t.remove_user(kernel), Err(PolicyError::Denied), "a kernel rule");
        assert_eq!(t.remove_user(999), Err(PolicyError::NotFound));
        t.remove_user(id).unwrap();
        assert_eq!(t.remove_user(id), Err(PolicyError::NotFound));
        for _ in 0..MAX_USER_RULES {
            t.add_user(t_spec(), false).unwrap();
        }
        assert_eq!(t.add_user(t_spec(), false), Err(PolicyError::Full));
        assert_eq!(t.rules().iter().filter(|r| r.user).count(), MAX_USER_RULES);
    }

    fn t_spec() -> RuleSpec {
        RuleSpec {
            dir: Direction::Both,
            remote: [0; 4],
            prefix: 0,
            ports: (1, 1),
            proto: 0,
            pattern: Vec::new(),
            action: Action::Block,
        }
    }
}
