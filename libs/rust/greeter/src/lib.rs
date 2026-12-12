use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Greeting {
    pub message: String,
    pub backend: String,
    pub source: String,
    pub name_length: usize,
}

/// Builds a normalized greeting payload from a caller-provided name.
pub fn build_greeting(raw_name: &str, backend: &str) -> Greeting {
    let trimmed = raw_name.trim();
    let name = if trimmed.is_empty() { "World" } else { trimmed };

    Greeting {
        message: format!("Hello, {name}! Served by {backend} via custom Rust greeter crate."),
        backend: backend.to_string(),
        source: "libs/rust/greeter".to_string(),
        name_length: name.chars().count(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_greeting_for_trimmed_name() {
        let g = build_greeting("  Bazel  ", "axum");
        assert_eq!(
            g.message,
            "Hello, Bazel! Served by axum via custom Rust greeter crate."
        );
        assert_eq!(g.backend, "axum");
        assert_eq!(g.source, "libs/rust/greeter");
        assert_eq!(g.name_length, 5);
    }

    #[test]
    fn defaults_blank_name_to_world() {
        let g = build_greeting("   ", "axum");
        assert!(g.message.starts_with("Hello, World!"));
        assert_eq!(g.name_length, 5);
    }
}
