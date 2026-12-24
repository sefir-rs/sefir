//! A macro for closed sets of string values.
//!
//! Every enum gets stable `snake_case` names for the database and the API, a
//! parser, a JSON Schema listing the values, and a no-op `Validate`.

macro_rules! string_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $($(#[$vmeta:meta])* $variant:ident => $text:literal),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
        $vis enum $name {
            $($(#[$vmeta])* #[serde(rename = $text)] $variant),+
        }

        impl $name {
            /// Every value, in declaration order.
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            /// The stable name used in the database and the API.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }

            /// Parses a stored name.
            #[must_use]
            pub fn parse(value: &str) -> Option<Self> {
                match value { $($text => Some($name::$variant),)+ _ => None }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ::sefir::prelude::Schema for $name {
            fn schema() -> ::sefir::serde_json::Value {
                ::sefir::serde_json::json!({ "type": "string", "enum": [$($text),+] })
            }
        }

        impl ::sefir::prelude::Validate for $name {
            fn validate(&self, _path: &str, _errors: &mut ::sefir::ValidationErrors) {}
        }
    };
}

pub(crate) use string_enum;

#[cfg(test)]
#[allow(
    unreachable_pub,
    reason = "the macro emits `pub` items for a test-only enum"
)]
mod tests {
    string_enum! {
        /// A test enum.
        pub enum Color {
            /// Red.
            Red => "red",
            /// Dark blue.
            DarkBlue => "dark_blue",
        }
    }

    #[test]
    fn names_roundtrip_through_parse_display_and_serde() {
        for color in Color::ALL {
            assert_eq!(Color::parse(color.as_str()), Some(*color));
            assert_eq!(color.to_string(), color.as_str());
            let json = serde_json::to_string(color).unwrap();
            assert_eq!(json, format!("\"{}\"", color.as_str()));
            assert_eq!(serde_json::from_str::<Color>(&json).unwrap(), *color);
        }
        assert_eq!(Color::parse("RED"), None);
        assert!(serde_json::from_str::<Color>("\"green\"").is_err());
    }
}
