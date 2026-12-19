//! Embedded project templates and file rendering.

const MINIMAL_CARGO: &str = include_str!("../templates/minimal/Cargo.toml.tpl");
const MINIMAL_GITIGNORE: &str = include_str!("../templates/minimal/.gitignore");
const MINIMAL_README: &str = include_str!("../templates/minimal/README.md");
const MINIMAL_MAIN: &str = include_str!("../templates/minimal/src/main.rs");

const REST_CARGO: &str = include_str!("../templates/rest/Cargo.toml.tpl");
const REST_GITIGNORE: &str = include_str!("../templates/rest/.gitignore");
const REST_README: &str = include_str!("../templates/rest/README.md");
const REST_MAIN: &str = include_str!("../templates/rest/src/main.rs");
const REST_LIB: &str = include_str!("../templates/rest/src/lib.rs");

const PRODUCTION_CARGO: &str = include_str!("../templates/production/Cargo.toml.tpl");
const PRODUCTION_GITIGNORE: &str = include_str!("../templates/production/.gitignore");
const PRODUCTION_ENV: &str = include_str!("../templates/production/.env.example");
const PRODUCTION_README: &str = include_str!("../templates/production/README.md");
const PRODUCTION_COMPOSE: &str = include_str!("../templates/production/docker-compose.yml");
const PRODUCTION_DOCKERFILE: &str = include_str!("../templates/production/Dockerfile");
const PRODUCTION_MIGRATION: &str = include_str!("../templates/production/migrations/0001_init.sql");
const PRODUCTION_MAIN: &str = include_str!("../templates/production/src/main.rs");
const PRODUCTION_LIB: &str = include_str!("../templates/production/src/lib.rs");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Template {
    Minimal,
    Rest,
    Production,
}

impl Template {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        match value {
            "minimal" => Ok(Self::Minimal),
            "rest" => Ok(Self::Rest),
            "production" => Ok(Self::Production),
            other => Err(format!(
                "unknown template `{other}` (expected minimal, rest, or production)"
            )),
        }
    }

    pub(crate) fn files(self) -> Vec<(&'static str, &'static str)> {
        match self {
            Self::Minimal => vec![
                ("Cargo.toml", MINIMAL_CARGO),
                (".gitignore", MINIMAL_GITIGNORE),
                ("README.md", MINIMAL_README),
                ("src/main.rs", MINIMAL_MAIN),
            ],
            Self::Rest => vec![
                ("Cargo.toml", REST_CARGO),
                (".gitignore", REST_GITIGNORE),
                ("README.md", REST_README),
                ("src/main.rs", REST_MAIN),
                ("src/lib.rs", REST_LIB),
            ],
            Self::Production => vec![
                ("Cargo.toml", PRODUCTION_CARGO),
                (".gitignore", PRODUCTION_GITIGNORE),
                (".env.example", PRODUCTION_ENV),
                ("README.md", PRODUCTION_README),
                ("docker-compose.yml", PRODUCTION_COMPOSE),
                ("Dockerfile", PRODUCTION_DOCKERFILE),
                ("migrations/0001_init.sql", PRODUCTION_MIGRATION),
                ("src/main.rs", PRODUCTION_MAIN),
                ("src/lib.rs", PRODUCTION_LIB),
            ],
        }
    }
}
