use proc_macro2::{Literal, Span};
use quote::ToTokens;
use syn::punctuated::Punctuated;
use syn::{
    Attribute, Data, DeriveInput, Expr, ExprLit, ExprUnary, Fields, GenericArgument, Lit, Meta,
    Token, Type, TypePath, UnOp,
};

/// Rename rules supported by `#[serde(rename_all = "...")]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RenameRule {
    Lower,
    Upper,
    Pascal,
    Camel,
    Snake,
    ScreamingSnake,
    Kebab,
    ScreamingKebab,
}

impl RenameRule {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "lowercase" => Some(Self::Lower),
            "UPPERCASE" => Some(Self::Upper),
            "PascalCase" => Some(Self::Pascal),
            "camelCase" => Some(Self::Camel),
            "snake_case" => Some(Self::Snake),
            "SCREAMING_SNAKE_CASE" => Some(Self::ScreamingSnake),
            "kebab-case" => Some(Self::Kebab),
            "SCREAMING-KEBAB-CASE" => Some(Self::ScreamingKebab),
            _ => None,
        }
    }

    pub(crate) fn apply(self, name: &str) -> String {
        match self {
            Self::Lower => name.to_lowercase(),
            Self::Upper => name.to_uppercase(),
            Self::Snake => name.to_owned(),
            Self::ScreamingSnake => name.to_uppercase(),
            Self::Kebab => name.replace('_', "-"),
            Self::ScreamingKebab => name.to_uppercase().replace('_', "-"),
            Self::Pascal => to_pascal_case(name),
            Self::Camel => {
                let pascal = to_pascal_case(name);
                let mut chars = pascal.chars();
                match chars.next() {
                    Some(first) => first.to_lowercase().chain(chars).collect(),
                    None => String::new(),
                }
            }
        }
    }
}

fn to_pascal_case(name: &str) -> String {
    name.split('_')
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            let mut chars = segment.chars();
            match chars.next() {
                Some(first) => first
                    .to_uppercase()
                    .chain(chars.flat_map(char::to_lowercase))
                    .collect::<String>(),
                None => String::new(),
            }
        })
        .collect()
}

#[derive(Debug, Default)]
pub(crate) struct ContainerSerde {
    pub rename_all: Option<RenameRule>,
    pub deny_unknown_fields: bool,
}

#[derive(Debug, Default)]
pub(crate) struct FieldSerde {
    pub rename: Option<String>,
    pub skip: bool,
    pub default: bool,
}

pub(crate) fn container_serde(attrs: &[Attribute]) -> ContainerSerde {
    let mut result = ContainerSerde::default();
    for attr in attrs {
        if !attr.path().is_ident("serde") {
            continue;
        }
        let Ok(metas) = attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
        else {
            continue;
        };
        for meta in metas {
            match meta {
                Meta::NameValue(name_value) if name_value.path.is_ident("rename_all") => {
                    if let Expr::Lit(ExprLit {
                        lit: Lit::Str(value),
                        ..
                    }) = name_value.value
                    {
                        result.rename_all = RenameRule::parse(&value.value());
                    }
                }
                Meta::Path(path) if path.is_ident("deny_unknown_fields") => {
                    result.deny_unknown_fields = true;
                }
                _ => {}
            }
        }
    }
    result
}

pub(crate) fn field_serde(attrs: &[Attribute]) -> FieldSerde {
    let mut result = FieldSerde::default();
    for attr in attrs {
        if !attr.path().is_ident("serde") {
            continue;
        }
        let Ok(metas) = attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
        else {
            continue;
        };
        for meta in metas {
            match meta {
                Meta::NameValue(name_value) if name_value.path.is_ident("rename") => {
                    if let Expr::Lit(ExprLit {
                        lit: Lit::Str(value),
                        ..
                    }) = name_value.value
                    {
                        result.rename = Some(value.value());
                    }
                }
                Meta::Path(path) if path.is_ident("skip") => result.skip = true,
                Meta::Path(path)
                    if path.is_ident("skip_serializing")
                        || path.is_ident("skip_deserializing")
                        || path.is_ident("skip_serializing_if") =>
                {
                    result.skip = true;
                }
                Meta::Path(path) if path.is_ident("default") => result.default = true,
                Meta::NameValue(name_value) if name_value.path.is_ident("default") => {
                    result.default = true;
                }
                _ => {}
            }
        }
    }
    result
}

pub(crate) fn field_json_name(
    field_ident: &syn::Ident,
    field_serde: &FieldSerde,
    container_rule: Option<RenameRule>,
) -> String {
    if let Some(rename) = &field_serde.rename {
        return rename.clone();
    }
    let raw = field_ident.to_string();
    match container_rule {
        Some(rule) => rule.apply(&raw),
        None => raw,
    }
}

/// Field validation rules parsed from `#[validate(...)]`.
#[derive(Debug, Clone, Default)]
pub(crate) struct FieldRules {
    pub skip: bool,
    pub length_min: Option<usize>,
    pub length_max: Option<usize>,
    pub range_min: Option<f64>,
    pub range_max: Option<f64>,
    pub email: bool,
}

impl FieldRules {
    pub(crate) fn has_length(&self) -> bool {
        self.length_min.is_some() || self.length_max.is_some()
    }

    pub(crate) fn has_range(&self) -> bool {
        self.range_min.is_some() || self.range_max.is_some()
    }

    pub(crate) fn has_constraints(&self) -> bool {
        self.has_length() || self.has_range() || self.email
    }
}

pub(crate) fn parse_field_rules(attrs: &[Attribute]) -> syn::Result<FieldRules> {
    let mut rules = FieldRules::default();
    for attr in attrs {
        if !attr.path().is_ident("validate") {
            continue;
        }
        let metas = attr.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)?;
        if metas.is_empty() {
            return Err(syn::Error::new_spanned(
                attr,
                "empty `validate` attribute; expected `length(...)`, `range(...)`, `email`, or `skip`",
            ));
        }
        for meta in metas {
            match &meta {
                Meta::Path(path) if path.is_ident("email") => rules.email = true,
                Meta::Path(path) if path.is_ident("skip") => rules.skip = true,
                Meta::List(list) if list.path.is_ident("length") => {
                    let nested =
                        list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)?;
                    if nested.is_empty() {
                        return Err(syn::Error::new_spanned(
                            list,
                            "`length` needs at least `min` or `max`, for example `length(min = 1, max = 140)`",
                        ));
                    }
                    for item in nested {
                        match &item {
                            Meta::NameValue(name_value) if name_value.path.is_ident("min") => {
                                rules.length_min = Some(parse_usize(&name_value.value)?);
                            }
                            Meta::NameValue(name_value) if name_value.path.is_ident("max") => {
                                rules.length_max = Some(parse_usize(&name_value.value)?);
                            }
                            other => {
                                return Err(syn::Error::new_spanned(
                                    other,
                                    "unsupported `length` option; expected `min = <int>` or `max = <int>`",
                                ));
                            }
                        }
                    }
                }
                Meta::List(list) if list.path.is_ident("range") => {
                    let nested =
                        list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)?;
                    if nested.is_empty() {
                        return Err(syn::Error::new_spanned(
                            list,
                            "`range` needs at least `min` or `max`, for example `range(min = 0, max = 150)`",
                        ));
                    }
                    for item in nested {
                        match &item {
                            Meta::NameValue(name_value) if name_value.path.is_ident("min") => {
                                rules.range_min = Some(parse_f64(&name_value.value)?);
                            }
                            Meta::NameValue(name_value) if name_value.path.is_ident("max") => {
                                rules.range_max = Some(parse_f64(&name_value.value)?);
                            }
                            other => {
                                return Err(syn::Error::new_spanned(
                                    other,
                                    "unsupported `range` option; expected `min = <number>` or `max = <number>`",
                                ));
                            }
                        }
                    }
                }
                other => {
                    return Err(syn::Error::new_spanned(
                        other,
                        "unsupported validation rule; expected `length(...)`, `range(...)`, `email`, or `skip`",
                    ));
                }
            }
        }
    }
    if rules.skip && rules.has_constraints() {
        return Err(syn::Error::new(
            Span::call_site(),
            "`validate(skip)` cannot be combined with other validation rules",
        ));
    }
    if let (Some(min), Some(max)) = (rules.length_min, rules.length_max)
        && min > max
    {
        return Err(syn::Error::new(
            Span::call_site(),
            "`length(min = ...)` cannot be greater than `length(max = ...)`",
        ));
    }
    if let (Some(min), Some(max)) = (rules.range_min, rules.range_max)
        && min > max
    {
        return Err(syn::Error::new(
            Span::call_site(),
            "`range(min = ...)` cannot be greater than `range(max = ...)`",
        ));
    }
    Ok(rules)
}

fn parse_usize(expr: &Expr) -> syn::Result<usize> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Int(value),
            ..
        }) => {
            let parsed: u64 = value.base10_parse()?;
            usize::try_from(parsed)
                .map_err(|_| syn::Error::new_spanned(value, "length bound does not fit into usize"))
        }
        other => Err(syn::Error::new_spanned(
            other,
            "expected a non-negative integer literal",
        )),
    }
}

fn parse_f64(expr: &Expr) -> syn::Result<f64> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Int(value),
            ..
        }) => value.base10_parse::<f64>(),
        Expr::Lit(ExprLit {
            lit: Lit::Float(value),
            ..
        }) => value.base10_parse::<f64>(),
        Expr::Unary(ExprUnary {
            op: UnOp::Neg(_),
            expr: inner,
            ..
        }) => Ok(-parse_f64(inner)?),
        other => Err(syn::Error::new_spanned(other, "expected a numeric literal")),
    }
}

pub(crate) fn named_fields(input: &DeriveInput) -> syn::Result<Vec<&syn::Field>> {
    if !input.generics.params.is_empty() {
        return Err(syn::Error::new_spanned(
            &input.generics,
            "Sefir derives do not support generic or lifetime parameters yet; use a concrete DTO type",
        ));
    }
    let Data::Struct(data) = &input.data else {
        return Err(syn::Error::new_spanned(
            input,
            "Sefir derives currently support structs with named fields only",
        ));
    };
    let Fields::Named(fields) = &data.fields else {
        return Err(syn::Error::new_spanned(
            &data.fields,
            "Sefir derives require named fields, for example `struct User { name: String }`",
        ));
    };
    Ok(fields.named.iter().collect())
}

/// Removes references, `Option`, `Box`, and parentheses around a field type.
pub(crate) fn unwrap_type(mut ty: &Type) -> &Type {
    loop {
        match ty {
            Type::Group(group) => ty = &group.elem,
            Type::Paren(paren) => ty = &paren.elem,
            Type::Reference(reference) => ty = &reference.elem,
            Type::Path(type_path) if type_path.qself.is_none() => {
                let Some(segment) = type_path.path.segments.last() else {
                    break;
                };
                let name = segment.ident.to_string();
                if matches!(name.as_str(), "Option" | "Box")
                    && let Some(inner) = first_type_argument(&segment.arguments)
                {
                    ty = inner;
                    continue;
                }
                break;
            }
            _ => break,
        }
    }
    ty
}

pub(crate) fn type_name(ty: &Type) -> Option<String> {
    let ty = unwrap_type(ty);
    match ty {
        Type::Path(TypePath { qself: None, path }) => path
            .segments
            .last()
            .map(|segment| segment.ident.to_string()),
        _ => None,
    }
}

pub(crate) fn is_string_like(ty: &Type) -> bool {
    matches!(type_name(ty).as_deref(), Some("String" | "str"))
}

pub(crate) fn is_vec_like(ty: &Type) -> bool {
    matches!(
        type_name(ty).as_deref(),
        Some("Vec" | "VecDeque" | "HashSet" | "BTreeSet")
    )
}

pub(crate) fn is_numeric_like(ty: &Type) -> bool {
    matches!(
        type_name(ty).as_deref(),
        Some(
            "i8" | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "f32"
                | "f64"
        )
    )
}

pub(crate) fn first_type_argument(arguments: &syn::PathArguments) -> Option<&Type> {
    match arguments {
        syn::PathArguments::AngleBracketed(args) => args.args.iter().find_map(|arg| {
            if let GenericArgument::Type(ty) = arg {
                Some(ty)
            } else {
                None
            }
        }),
        _ => None,
    }
}

/// Joins rustdoc lines into a single description string.
pub(crate) fn doc_description(attrs: &[Attribute]) -> Option<String> {
    let mut lines = Vec::new();
    for attr in attrs {
        if !attr.path().is_ident("doc") {
            continue;
        }
        if let Meta::NameValue(name_value) = &attr.meta
            && let Expr::Lit(ExprLit {
                lit: Lit::Str(value),
                ..
            }) = &name_value.value
        {
            let text = value.value();
            let trimmed = text.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                lines.push(trimmed.to_owned());
            }
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join(" "))
    }
}

pub(crate) fn usize_token(value: usize) -> proc_macro2::TokenStream {
    Literal::usize_unsuffixed(value).into_token_stream()
}

pub(crate) fn f64_token(value: f64) -> proc_macro2::TokenStream {
    Literal::f64_unsuffixed(value).into_token_stream()
}
