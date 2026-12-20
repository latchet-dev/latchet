use latchet_proto::errors::{ErrorCode, ErrorObject};

/// How this machine is classified in the control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Computer,
    Server,
}

impl NodeKind {
    /// Wire and CLI string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Computer => "computer",
            Self::Server => "server",
        }
    }

    /// Parses an explicit `--kind` value, returning a structured error with a hint on unknown input.
    pub fn parse(raw: &str) -> Result<Self, ErrorObject> {
        match raw {
            "computer" => Ok(Self::Computer),
            "server" => Ok(Self::Server),
            _ => Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("Unknown --kind '{raw}'."),
            )
            .with_hint("Use --kind computer or --kind server.")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepts_computer_and_server_and_gives_hint_for_unknown() {
        assert_eq!(
            NodeKind::parse("computer").expect("computer"),
            NodeKind::Computer
        );
        assert_eq!(NodeKind::parse("server").expect("server"), NodeKind::Server);
        let err = NodeKind::parse("desktop").expect_err("unknown kind must fail");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("desktop"), "{err:?}");
        assert!(
            err.hint.contains("computer") && err.hint.contains("server"),
            "{err:?}"
        );
    }
}
